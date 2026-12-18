use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::WinSxSComponentStoreInfo;
use broomie_core::optimizer::{
    BlockDiscardInfo, DiscardableMountInfo, MacosVmFstrimTarget, OptimizationAction,
    OptimizationCategory, OptimizationOutcome, OptimizationRecommendation, OptimizationRegistry,
    OptimizationRisk, OptimizationRule, OptimizationSeverity, OptimizationSummary, OptimizeContext,
    build_colima_fstrim_recommendations, build_fstrim_now_recommendation,
    build_hibernation_disable_recommendation, build_lima_fstrim_recommendations,
    build_macos_font_cache_reset_recommendation, build_macos_launchservices_rebuild_recommendation,
    build_macos_quicklook_reset_recommendation, build_macos_spotlight_reindex_advisory,
    build_vss_shadowstorage_recommendation, build_winsxs_cleanup_recommendation,
    detect_vm_hypervisor_from_strings, discover_colima_instances, discover_lima_instances,
    evaluate_btrfs_health_balance, evaluate_btrfs_resize_max, find_oversized_macos_system_dbs,
    has_journald_size_cap, is_valid_vm_instance_name, is_vpn_active_from_routes,
    measure_windows_explorer_caches, parse_btrfs_mounts_missing_discard, parse_btrfs_usage_bytes,
    parse_colima_list_json, parse_defaults_bool, parse_desktop_exec_binary,
    parse_discardable_mounts, parse_failed_systemd_units, parse_fstrim_timer_needs_enable,
    parse_fstrim_verbose_summary, parse_lima_list_json, parse_luks_missing_discard,
    parse_plist_launch_program, parse_plutil_lint_failures, parse_spotlight_orphan_bundle_ids,
    parse_systemd_resolved_active, parse_vss_shadowstorage_output, parse_windows_trim_disabled,
    should_recommend_btrfs_balance, should_vacuum_sqlite,
};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, ElevationTool, LinuxDistro,
    MockElevationRunner, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
};
use broomie_core::recovery::PreMutationSnapshotProvider;
use broomie_core::storage::StorageDb;
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, MockCoreBackend,
    RealCoreBackend,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn cow_vault_test_config() -> BroomieConfig {
    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cfg
}

fn linux_profile(privilege: PrivilegeLevel) -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "opt-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    }
}

fn macos_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::MacOs {
            version: "15.2".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Aqua".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Osascript, ElevationTool::Sudo],
    }
}

fn windows_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Windows {
            build: "26100".to_string(),
        },
        arch: "x86_64".to_string(),
        hostname: "win-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("WindowsExplorer".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::WindowsUac],
    }
}

#[allow(clippy::expect_used)]
async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .expect("backend command should succeed");
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    out
}

#[test]
fn parse_btrfs_mounts_missing_discard_filters_accurately() {
    let proc_mounts = "\
/dev/mapper/cryptroot / btrfs rw,noatime,compress=zstd:3,ssd,space_cache=v2,subvol=/@ 0 0
/dev/mapper/cryptroot /home btrfs rw,noatime,discard=async,subvol=/@home 0 0
/dev/sdb1 /mnt/data btrfs rw,relatime,discard 0 0
/dev/sdc1 /mnt/ro btrfs ro,relatime 0 0
/dev/sdd1 /mnt/space\\040dir btrfs rw,relatime 0 0
/dev/nvme0n1p1 /boot vfat rw,relatime 0 0
";

    let missing = parse_btrfs_mounts_missing_discard(proc_mounts);
    assert_eq!(missing.len(), 3);
    assert_eq!(missing[0].mount_point, "/");
    assert_eq!(missing[1].mount_point, "/mnt/data");
    assert_eq!(missing[2].mount_point, "/mnt/space dir");
}

#[test]
fn parse_luks_missing_discard_handles_cmdline_and_crypttab() {
    let mounts = "/dev/mapper/cryptroot / btrfs rw,noatime 0 0\n";

    // Arch cryptdevice without :allow-discards
    let missing_arch = parse_luks_missing_discard(
        mounts,
        "quiet rw cryptdevice=UUID=aaaa-bbbb:cryptroot root=/dev/mapper/cryptroot",
        None,
    );
    assert_eq!(missing_arch.len(), 1);
    assert_eq!(missing_arch[0].mapper_name, "cryptroot");

    // Arch cryptdevice with :allow-discards
    let ok_arch = parse_luks_missing_discard(
        mounts,
        "quiet rw cryptdevice=UUID=aaaa-bbbb:cryptroot:allow-discards root=/dev/mapper/cryptroot",
        None,
    );
    assert!(ok_arch.is_empty());

    // systemd initrd without discard
    let missing_sd = parse_luks_missing_discard(
        mounts,
        "rd.luks.name=aaaa-bbbb=cryptroot root=/dev/mapper/cryptroot",
        None,
    );
    assert_eq!(missing_sd.len(), 1);

    // systemd initrd with rd.luks.options=discard
    let ok_sd = parse_luks_missing_discard(
        mounts,
        "rd.luks.name=aaaa-bbbb=cryptroot rd.luks.options=discard root=/dev/mapper/cryptroot",
        None,
    );
    assert!(ok_sd.is_empty());

    // /etc/crypttab missing discard vs enabled
    let crypttab_missing = "# comment\ncryptroot UUID=aaaa-bbbb none luks\n";
    assert_eq!(
        parse_luks_missing_discard(mounts, "", Some(crypttab_missing)).len(),
        1
    );

    let crypttab_ok = "cryptroot UUID=aaaa-bbbb none luks,discard\n";
    assert!(parse_luks_missing_discard(mounts, "", Some(crypttab_ok)).is_empty());
}

#[test]
fn parse_btrfs_usage_bytes_detects_healthy_low_unalloc_and_fragmented() {
    const GIB: u64 = 1024 * 1024 * 1024;

    // 1. Healthy: 500 GiB total, 200 GiB allocated, 300 GiB unallocated (60%), 180 GiB used
    let healthy_out = format!(
        "\
Overall:
    Device size:                  {}
    Device allocated:             {}
    Device unallocated:           {}
    Device missing:                         0
    Used:                         {}

Data,single: Size:{}, Used:{}
Metadata,DUP: Size:{}, Used:{}
",
        500 * GIB,
        200 * GIB,
        300 * GIB,
        180 * GIB,
        190 * GIB,
        175 * GIB,
        5 * GIB,
        2 * GIB
    );
    let healthy = parse_btrfs_usage_bytes(&healthy_out).expect("parse healthy btrfs");
    assert_eq!(healthy.device_size_bytes, 500 * GIB);
    assert_eq!(healthy.used_bytes, 180 * GIB);
    assert!(!should_recommend_btrfs_balance(&healthy));

    // 2. Low unallocated ratio (< 15%): 500 GiB total, 450 GiB allocated, 50 GiB unallocated (10%)
    let low_ratio_out = format!(
        "\
Overall:
    Device size:                  {}
    Device allocated:             {}
    Device unallocated:           {}
    Used:                         {}
",
        500 * GIB,
        450 * GIB,
        50 * GIB,
        420 * GIB
    );
    let low_ratio = parse_btrfs_usage_bytes(&low_ratio_out).expect("parse low ratio btrfs");
    assert!(should_recommend_btrfs_balance(&low_ratio));

    // 3. Low absolute unallocated (< 10 GiB even if > 15%): 20 GiB total, 8 GiB unallocated (40%)
    let low_abs_out = format!(
        "\
Overall:
    Device size:                  {}
    Device allocated:             {}
    Device unallocated:           {}
    Used:                         {}
",
        20 * GIB,
        12 * GIB,
        8 * GIB,
        11 * GIB
    );
    let low_abs = parse_btrfs_usage_bytes(&low_abs_out).expect("parse low abs btrfs");
    assert!(should_recommend_btrfs_balance(&low_abs));

    // 4. Fragmented (>= 64 GiB unused overhead AND >= 20% overhead, even with > 15% unallocated):
    // 500 GiB total, 300 GiB allocated, 200 GiB unallocated (40%), 180 GiB used -> 120 GiB overhead (40%)
    let frag_out = format!(
        "\
Overall:
    Device size:                  {}
    Device allocated:             {}
    Device unallocated:           {}
    Used:                         {}
",
        500 * GIB,
        300 * GIB,
        200 * GIB,
        180 * GIB
    );
    let frag = parse_btrfs_usage_bytes(&frag_out).expect("parse fragmented btrfs");
    assert!(should_recommend_btrfs_balance(&frag));
}

#[test]
fn journald_cap_windows_trim_vm_and_macos_parsers() {
    // journald SystemMaxUse
    assert!(!has_journald_size_cap(&[
        "[Journal]\n#SystemMaxUse=\n#Storage=persistent\n"
    ]));
    assert!(!has_journald_size_cap(&[
        "[Journal]\nSystemMaxUse=   # empty\n"
    ]));
    assert!(!has_journald_size_cap(&[
        "[OtherSection]\nSystemMaxUse=500M\n"
    ]));
    assert!(has_journald_size_cap(&[
        "[Journal]\n#SystemMaxUse=\n",
        "[Journal]\nSystemMaxUse=500M\n",
    ]));

    // Windows fsutil DisableDeleteNotify
    assert_eq!(
        parse_windows_trim_disabled("DisableDeleteNotify = 0\n"),
        Some(false)
    );
    assert_eq!(
        parse_windows_trim_disabled(
            "NTFS DisableDeleteNotify = 0  (Allows TRIM operations)\n\
             ReFS DisableDeleteNotify = 0  (Allows TRIM operations)\n"
        ),
        Some(false)
    );
    assert_eq!(
        parse_windows_trim_disabled("NTFS DisableDeleteNotify = 0\nReFS DisableDeleteNotify = 1\n"),
        Some(true)
    );
    assert_eq!(parse_windows_trim_disabled("unrecognized output"), None);

    // VM hypervisor detection
    assert_eq!(
        detect_vm_hypervisor_from_strings(
            Some("Standard PC (Q35 + ICH9, 2009)"),
            Some("QEMU"),
            None
        ),
        Some("QEMU/KVM".to_string())
    );
    assert_eq!(
        detect_vm_hypervisor_from_strings(Some("Proxmox VE"), Some("QEMU"), Some("kvm")),
        Some("Proxmox / QEMU-KVM".to_string())
    );
    assert_eq!(
        detect_vm_hypervisor_from_strings(Some("VMware Virtual Platform"), None, None),
        Some("VMware".to_string())
    );
    assert_eq!(
        detect_vm_hypervisor_from_strings(Some("VirtualBox"), Some("innotek GmbH"), None),
        Some("VirtualBox".to_string())
    );
    assert_eq!(
        detect_vm_hypervisor_from_strings(Some("ThinkPad X1 Carbon"), Some("LENOVO"), Some("none")),
        None
    );

    // Misc parsers
    assert!(parse_fstrim_timer_needs_enable("disabled\n"));
    assert!(!parse_fstrim_timer_needs_enable("enabled\n"));
    assert_eq!(parse_defaults_bool("1\n"), Some(true));
    assert_eq!(parse_defaults_bool("0\n"), Some(false));

    let plist = r#"
    <plist version="1.0">
    <dict>
        <key>Label</key><string>com.example.helper</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/MissingApp.app/Contents/MacOS/helper</string>
            <string>--daemon</string>
        </array>
    </dict>
    </plist>
    "#;
    assert_eq!(
        parse_plist_launch_program(plist).as_deref(),
        Some("/Applications/MissingApp.app/Contents/MacOS/helper")
    );
}

struct DummyRule;

impl OptimizationRule for DummyRule {
    fn id(&self) -> &'static str {
        "opt.custom.dummy"
    }

    fn is_supported(&self, _profile: &PlatformProfile) -> bool {
        true
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Dummy custom rule".to_string(),
            category: OptimizationCategory::Developer,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Custom check triggered".to_string(),
                evidence: vec!["metric=42".to_string()],
                why_it_matters: "Demonstrates plugin extensibility".to_string(),
                expected_outcome: "Completes cleanly".to_string(),
                rollback_note: None,
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec!["No-op".to_string()],
                docs_hint: None,
            },
            reversible: true,
        }]
    }
}

#[test]
fn optimization_registry_gates_by_platform_and_supports_custom_rules() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let builtins = OptimizationRegistry::with_builtins();

    let linux_prof = linux_profile(PrivilegeLevel::User);
    let mac_prof = macos_profile();
    let win_prof = windows_profile();

    assert_eq!(
        builtins
            .rules()
            .iter()
            .filter(|r| r.is_supported(&linux_prof))
            .count(),
        15
    );
    assert_eq!(
        builtins
            .rules()
            .iter()
            .filter(|r| r.is_supported(&mac_prof))
            .count(),
        16
    );
    assert_eq!(
        builtins
            .rules()
            .iter()
            .filter(|r| r.is_supported(&win_prof))
            .count(),
        15
    );
    assert_eq!(builtins.rules().len(), 43);
    assert!(
        builtins
            .rules()
            .iter()
            .any(|r| r.id() == "opt.storage.colima_fstrim")
    );
    assert!(
        builtins
            .rules()
            .iter()
            .any(|r| r.id() == "opt.storage.lima_fstrim")
    );
    assert!(
        builtins
            .rules()
            .iter()
            .any(|r| r.id() == "opt.hardware.health")
    );
    assert!(
        builtins
            .rules()
            .iter()
            .any(|r| r.id() == "opt.storage.btrfs_snapshots")
    );

    let mut custom_reg = OptimizationRegistry::new();
    custom_reg.register(Box::new(DummyRule));
    let ctx = OptimizeContext {
        profile: &linux_prof,
        paths: &paths,
    };
    let report = custom_reg.scan(&ctx);
    assert_eq!(report.scanned_rules, 1);
    assert_eq!(report.recommendations.len(), 1);
    assert_eq!(report.recommendations[0].id, "opt.custom.dummy");
}

#[tokio::test]
async fn mock_core_backend_scan_and_apply_optimizations() {
    let secret = "mock-opt-secret";
    let mock = MockCoreBackend::new().with_elevation_password(secret);

    let scan_evs = dispatch(&mock, CoreCommand::ScanOptimizations).await;
    let report = match scan_evs.as_slice() {
        [CoreEvent::OptimizationsReady(r)] => r,
        other => panic!("unexpected scan events: {other:?}"),
    };
    assert_eq!(report.recommendations.len(), 3);
    for rec in &report.recommendations {
        assert!(!rec.summary.root_cause.is_empty());
        assert!(!rec.summary.evidence.is_empty());
        assert!(!rec.summary.why_it_matters.is_empty());
        assert!(!rec.summary.expected_outcome.is_empty());
    }

    let elevated_rec = report
        .recommendations
        .iter()
        .find(|r| {
            matches!(
                &r.action,
                OptimizationAction::Command {
                    requires_elevation: Some(_),
                    ..
                }
            )
        })
        .cloned()
        .expect("elevated rec");
    let user_rec = report
        .recommendations
        .iter()
        .find(|r| {
            matches!(
                &r.action,
                OptimizationAction::Command {
                    requires_elevation: None,
                    ..
                }
            )
        })
        .cloned()
        .expect("user rec");
    let advisory_rec = report
        .recommendations
        .iter()
        .find(|r| matches!(&r.action, OptimizationAction::Advisory { .. }))
        .cloned()
        .expect("advisory rec");

    // 1. Advisory returns Attention without needing auth
    let adv_evs = dispatch(
        &mock,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(advisory_rec),
            dry_run: false,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await;
    assert!(matches!(
        adv_evs.as_slice(),
        [CoreEvent::OptimizationApplied(r)] if r.outcome == OptimizationOutcome::Attention
    ));

    // 2. DryRun returns DryRun without validating password
    let dry_evs = dispatch(
        &mock,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(elevated_rec.clone()),
            dry_run: true,
            credential: ElevationCredential::Password(ElevationPassword::new("wrong".to_string())),
        },
    )
    .await;
    assert!(matches!(
        dry_evs.as_slice(),
        [CoreEvent::OptimizationApplied(r)] if r.outcome == OptimizationOutcome::DryRun && r.dry_run
    ));

    // 3. Wrong password emits ElevationAuthFailed and returns Err(ElevationAuthFailed)
    let (tx_bad, mut rx_bad) = mpsc::channel(16);
    let err = mock
        .execute(
            CoreCommand::ApplyOptimization {
                recommendation: Box::new(elevated_rec.clone()),
                dry_run: false,
                credential: ElevationCredential::Password(ElevationPassword::new(
                    "wrong".to_string(),
                )),
            },
            tx_bad,
            CancellationToken::new(),
        )
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, BroomieError::ElevationAuthFailed(_)));
    assert!(matches!(
        rx_bad.try_recv().ok(),
        Some(CoreEvent::ElevationAuthFailed(_))
    ));

    // 4. Right password succeeds and records Optimize audit entry
    let ok_elev_evs = dispatch(
        &mock,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(elevated_rec),
            dry_run: false,
            credential: ElevationCredential::Password(ElevationPassword::new(secret.to_string())),
        },
    )
    .await;
    assert!(matches!(
        ok_elev_evs.as_slice(),
        [CoreEvent::OptimizationApplied(r)] if r.outcome == OptimizationOutcome::Applied && !r.dry_run
    ));

    // 5. Non-elevated command succeeds directly
    let ok_user_evs = dispatch(
        &mock,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(user_rec),
            dry_run: false,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await;
    assert!(matches!(
        ok_user_evs.as_slice(),
        [CoreEvent::OptimizationApplied(r)] if r.outcome == OptimizationOutcome::Applied
    ));

    // Audit log contains Optimize entries and zero secret leakage
    let audit_evs = dispatch(&mock, CoreCommand::ListAuditLogs { limit: 10 }).await;
    let logs = match audit_evs.as_slice() {
        [CoreEvent::AuditLogsReady(logs)] => logs,
        other => panic!("unexpected audit events: {other:?}"),
    };
    assert!(
        logs.iter()
            .any(|l| l.deletion_mode == "Optimize" && l.outcome == "Applied")
    );
    assert!(
        logs.iter()
            .any(|l| l.deletion_mode == "Optimize" && l.outcome == "DryRun")
    );
    assert!(logs.iter().all(|l| {
        !l.path.contains(secret) && l.error_msg.as_deref().is_none_or(|m| !m.contains(secret))
    }));
}

#[tokio::test]
async fn real_core_backend_apply_optimization_with_mock_elevation_runner_and_read_only() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let profile = linux_profile(PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let secret = "super-secret-opt-pw";
    let runner = Arc::new(MockElevationRunner::new().with_expected_password(secret));

    let backend = RealCoreBackend::with_context(
        profile.clone(),
        paths.clone(),
        cow_vault_test_config(),
        Some(db),
    )
    .expect("backend")
    .with_elevation_runner(runner.clone());

    let elevated_rec = OptimizationRecommendation {
        id: "opt.storage.fstrim_now".to_string(),
        title: "Run fstrim -av".to_string(),
        category: OptimizationCategory::Storage,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "Unused blocks".to_string(),
            evidence: vec!["/dev/sda discard_max_bytes=4096".to_string()],
            why_it_matters: "Reclaim thin pool blocks".to_string(),
            expected_outcome: "Runs fstrim -av".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "fstrim".to_string(),
            args: vec!["-av".to_string()],
            requires_elevation: ElevationPlan::for_command(
                &profile,
                "fstrim",
                &["-av"],
                "Run fstrim -av",
            ),
        },
        reversible: false,
    };

    let advisory_rec = OptimizationRecommendation {
        id: "opt.storage.vm_discard_advisory".to_string(),
        title: "VM Discard Advisory".to_string(),
        category: OptimizationCategory::Virtualization,
        severity: OptimizationSeverity::Critical,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "VM guest".to_string(),
            evidence: vec!["QEMU".to_string()],
            why_it_matters: "Thin pool io-error".to_string(),
            expected_outcome: "Enable discard=on".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec!["Enable discard=on in Proxmox".to_string()],
            docs_hint: None,
        },
        reversible: true,
    };

    // JSON serialization of ApplyOptimization omits password
    let cmd_json = serde_json::to_string(&CoreCommand::ApplyOptimization {
        recommendation: Box::new(elevated_rec.clone()),
        dry_run: false,
        credential: ElevationCredential::Password(ElevationPassword::new(secret.to_string())),
    })
    .expect("serialize ApplyOptimization");
    assert!(!cmd_json.contains(secret));

    // 1. Dry-run skips auth and execution, records DryRun audit
    let dry_evs = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(elevated_rec.clone()),
            dry_run: true,
            credential: ElevationCredential::Password(ElevationPassword::new("bad".to_string())),
        },
    )
    .await;
    assert!(matches!(
        dry_evs.as_slice(),
        [CoreEvent::OptimizationApplied(r)] if r.outcome == OptimizationOutcome::DryRun && r.dry_run
    ));
    assert_eq!(runner.validate_calls(), 0);
    assert!(runner.executed_commands().is_empty());

    // 2. Advisory returns Attention without auth or execution
    let adv_evs = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(advisory_rec),
            dry_run: false,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await;
    assert!(matches!(
        adv_evs.as_slice(),
        [CoreEvent::OptimizationApplied(r)] if r.outcome == OptimizationOutcome::Attention
    ));
    assert_eq!(runner.validate_calls(), 0);
    assert!(runner.executed_commands().is_empty());

    // 3. Wrong password returns ElevationAuthFailed, 1 validate call, 0 exec calls
    let (tx_bad, mut rx_bad) = mpsc::channel(16);
    let bad_res = backend
        .execute(
            CoreCommand::ApplyOptimization {
                recommendation: Box::new(elevated_rec.clone()),
                dry_run: false,
                credential: ElevationCredential::Password(ElevationPassword::new(
                    "wrong-pw".to_string(),
                )),
            },
            tx_bad,
            CancellationToken::new(),
        )
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(bad_res, BroomieError::ElevationAuthFailed(_)));
    assert!(matches!(
        rx_bad.try_recv().ok(),
        Some(CoreEvent::ElevationAuthFailed(_))
    ));
    assert_eq!(runner.validate_calls(), 1);
    assert!(runner.executed_commands().is_empty());

    // 4. Right password executes elevated command and writes SQLite audit log
    let ok_evs = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(elevated_rec.clone()),
            dry_run: false,
            credential: ElevationCredential::Password(ElevationPassword::new(secret.to_string())),
        },
    )
    .await;
    assert!(matches!(
        ok_evs.as_slice(),
        [CoreEvent::OptimizationApplied(r)] if r.outcome == OptimizationOutcome::Applied && !r.dry_run
    ));
    assert_eq!(runner.validate_calls(), 2);
    assert_eq!(
        runner.executed_commands(),
        vec![(
            "sudo".to_string(),
            vec![
                "-S".to_string(),
                "-p".to_string(),
                String::new(),
                "--".to_string(),
                "fstrim".to_string(),
                "-av".to_string()
            ]
        )]
    );

    // 4b. TOCTOU expired sudo -n guard: empty password when passwordless=false fails cleanly
    //     without calling validate_password (`sudo -S -k`), preventing PAM lockout increments.
    let (tx_empty, mut rx_empty) = mpsc::channel(16);
    let empty_res = backend
        .execute(
            CoreCommand::ApplyOptimization {
                recommendation: Box::new(elevated_rec.clone()),
                dry_run: false,
                credential: ElevationCredential::Password(ElevationPassword::new(String::new())),
            },
            tx_empty,
            CancellationToken::new(),
        )
        .await
        .expect_err("empty password when sudo -n is inactive must fail");
    assert!(matches!(empty_res, BroomieError::ElevationAuthFailed(_)));
    assert!(matches!(
        rx_empty.try_recv().ok(),
        Some(CoreEvent::ElevationAuthFailed(_))
    ));
    assert_eq!(runner.validate_calls(), 2);
    assert_eq!(runner.executed_commands().len(), 1);

    let logs = backend
        .storage()
        .expect("storage")
        .list_audit_logs(10)
        .expect("list audit logs");
    assert!(logs.iter().any(|l| {
        l.cleaner_id == "opt.storage.fstrim_now"
            && l.deletion_mode == "Optimize"
            && l.outcome == "Applied"
    }));
    assert!(logs.iter().any(|l| {
        l.cleaner_id == "opt.storage.fstrim_now"
            && l.deletion_mode == "Optimize"
            && l.outcome == "DryRun"
    }));
    assert!(logs.iter().all(|l| {
        !l.path.contains(secret) && l.error_msg.as_deref().is_none_or(|m| !m.contains(secret))
    }));

    // 5. Read-only backend allows ScanOptimizations but refuses ApplyOptimization
    let ro_backend = RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
        .expect("ro backend")
        .with_read_only(true);
    let ro_scan = dispatch(&ro_backend, CoreCommand::ScanOptimizations).await;
    assert!(matches!(
        ro_scan.as_slice(),
        [CoreEvent::OptimizationsReady(r)] if r.scanned_rules == 15
    ));

    let (tx_ro, _rx_ro) = mpsc::channel(8);
    let ro_err = ro_backend
        .execute(
            CoreCommand::ApplyOptimization {
                recommendation: Box::new(elevated_rec),
                dry_run: false,
                credential: ElevationCredential::NativePrompt,
            },
            tx_ro,
            CancellationToken::new(),
        )
        .await
        .expect_err("read_only backend must reject ApplyOptimization");
    assert!(ro_err.to_string().contains("read-only"));
}

#[tokio::test]
async fn real_core_backend_non_elevated_command_and_failure_audit() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let profile = linux_profile(PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let backend = RealCoreBackend::with_context(profile, paths, cow_vault_test_config(), Some(db))
        .expect("backend");

    // Non-elevated NUL-byte command returns Failed without crashing and writes audit log
    let nul_rec = OptimizationRecommendation {
        id: "opt.test.nul".to_string(),
        title: "Invalid NUL command".to_string(),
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
            program: "echo".to_string(),
            args: vec!["bad\0arg".to_string()],
            requires_elevation: None,
        },
        reversible: true,
    };

    let nul_evs = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(nul_rec),
            dry_run: false,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await;
    assert!(matches!(
        nul_evs.as_slice(),
        [CoreEvent::OptimizationApplied(r)] if r.outcome == OptimizationOutcome::Failed
    ));

    // Missing binary returns Failed and records audit
    let missing_rec = OptimizationRecommendation {
        id: "opt.test.missing_bin".to_string(),
        title: "Missing binary".to_string(),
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
            program: "broomie-nonexistent-opt-binary-xyz".to_string(),
            args: Vec::new(),
            requires_elevation: None,
        },
        reversible: true,
    };

    let missing_evs = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(missing_rec),
            dry_run: false,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await;
    assert!(matches!(
        missing_evs.as_slice(),
        [CoreEvent::OptimizationApplied(r)] if r.outcome == OptimizationOutcome::Failed
    ));

    let logs = backend
        .storage()
        .expect("storage")
        .list_audit_logs(10)
        .expect("audit logs");
    assert_eq!(logs.len(), 2);
    assert!(
        logs.iter()
            .all(|l| l.deletion_mode == "Optimize" && l.outcome == "Failed")
    );
}

#[test]
fn optimization_parsers_cover_all_system_and_desktop_rules() {
    // 1. VPN route detection (macOS + Linux)
    let mac_vpn = "\
   route to: default
destination: default
    gateway: link#22
  interface: utun4
";
    assert!(is_vpn_active_from_routes(mac_vpn));

    let mac_netstat_vpn = "\
Destination        Gateway            Flags               Netif Expire
default            10.8.0.1           UGScg               ppp0
";
    assert!(is_vpn_active_from_routes(mac_netstat_vpn));

    let linux_wg_vpn = "default dev wg0 scope link\n";
    assert!(is_vpn_active_from_routes(linux_wg_vpn));
    assert!(is_vpn_active_from_routes(
        "default via 100.64.0.1 dev tailscale0\n"
    ));
    assert!(is_vpn_active_from_routes(
        "0.0.0.0/0 dev tun0 proto static\n"
    ));

    let normal_route = "\
   route to: default
  interface: en0
default via 192.168.1.1 dev eth0 proto dhcp
";
    assert!(!is_vpn_active_from_routes(normal_route));

    // 2. plutil -lint failure parser
    let plutil_out = "\
/Users/alice/Library/Preferences/com.good.app.plist: OK
/Users/alice/Library/Preferences/com.bad.app.plist: Property List error: Unexpected character b at line 1
/Users/alice/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl2: Conversion of string failed
";
    let failures = parse_plutil_lint_failures(plutil_out);
    assert_eq!(failures.len(), 2);
    assert!(failures[0].ends_with("com.bad.app.plist"));
    assert!(failures[1].ends_with("com.apple.LSSharedFileList.RecentDocuments.sfl2"));

    // 3. SQLite freelist threshold (<= 100 MiB && >= 0.05)
    assert!(!should_vacuum_sqlite(0, 0.50));
    assert!(!should_vacuum_sqlite(1024 * 1024, 0.049));
    assert!(should_vacuum_sqlite(1024 * 1024, 0.05));
    assert!(should_vacuum_sqlite(100 * 1024 * 1024, 0.12));
    assert!(!should_vacuum_sqlite(100 * 1024 * 1024 + 1, 0.50));
    assert!(!should_vacuum_sqlite(1024, f64::NAN));

    // 4. Spotlight orphan bundle IDs
    let spotlight_out = r#"(
    "System.AddressBook",
    "com.apple.Notes",
    "MENU_EXPRESSION",
    "APPLICATIONS",
    "com.installed.KeepApp",
    "com.removed.OrphanApp",
    "org.stale.Tool"
)"#;
    let installed = vec!["com.installed.keepapp".to_string()];
    let orphans = parse_spotlight_orphan_bundle_ids(spotlight_out, &installed);
    assert_eq!(
        orphans,
        vec![
            "com.removed.OrphanApp".to_string(),
            "org.stale.Tool".to_string()
        ]
    );

    // 5. macOS oversized Quarantine / Notification / CoreDuet DBs
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let quarantine = home.join("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2");
    std::fs::create_dir_all(quarantine.parent().expect("parent")).expect("mkdir");
    let f = std::fs::File::create(&quarantine).expect("create quarantine");
    f.set_len(51 * 1024 * 1024).expect("sparse 51 MiB");
    let knowledge = home.join("Library/Application Support/Knowledge/knowledgeC.db");
    std::fs::create_dir_all(knowledge.parent().expect("parent")).expect("mkdir");
    let fk = std::fs::File::create(&knowledge).expect("create knowledge");
    fk.set_len(80 * 1024 * 1024)
        .expect("sparse 80 MiB (below 100 MiB)");

    let oversized = find_oversized_macos_system_dbs(&home);
    assert_eq!(oversized.len(), 1);
    assert_eq!(oversized[0].label, "QuarantineEventsV2");

    // 6. systemd-resolved active parser
    assert!(parse_systemd_resolved_active("active\n"));
    assert!(parse_systemd_resolved_active(
        "Cache\n  Current Cache Size: 42\n  Cache Hits: 100\n"
    ));
    assert!(!parse_systemd_resolved_active("inactive\n"));

    // 7. Failed systemd units parser
    let failed_out = "\
● syncthing.service        loaded failed failed Syncthing
  backup.timer             loaded failed failed Nightly Backup
* broken-helper.service    loaded failed failed Helper
0 loaded units listed.
";
    assert_eq!(
        parse_failed_systemd_units(failed_out),
        vec![
            "syncthing.service".to_string(),
            "backup.timer".to_string(),
            "broken-helper.service".to_string(),
        ]
    );

    // 8. Broken .desktop Exec= parser
    let desktop1 = "\
[Desktop Entry]
Type=Application
Name=Old App
Exec=\"/opt/My Old App/bin/launcher\" --flag %U

[Desktop Action NewWindow]
Exec=/usr/bin/true
";
    assert_eq!(
        parse_desktop_exec_binary(desktop1).as_deref(),
        Some("/opt/My Old App/bin/launcher")
    );

    let desktop_env = "\
[Desktop Entry]
Name=Wrapped
Exec=env FOO=1 BAR=2 /opt/missing/tool --serve
";
    assert_eq!(
        parse_desktop_exec_binary(desktop_env).as_deref(),
        Some("/opt/missing/tool")
    );

    let desktop_hidden = "\
[Desktop Entry]
Hidden=true
Exec=/opt/missing/hidden
";
    assert_eq!(parse_desktop_exec_binary(desktop_hidden), None);

    // 9. Windows Explorer iconcache / thumbcache measurement
    let explorer_dir = tmp.path().join("Explorer");
    std::fs::create_dir_all(&explorer_dir).expect("mkdir explorer");
    std::fs::write(explorer_dir.join("iconcache_256.db"), vec![0u8; 1024]).expect("iconcache");
    std::fs::write(explorer_dir.join("thumbcache_1024.db"), vec![0u8; 2048]).expect("thumbcache");
    std::fs::write(explorer_dir.join("unrelated.dat"), vec![0u8; 9999]).expect("unrelated");
    let (bytes, count) = measure_windows_explorer_caches(&explorer_dir);
    assert_eq!(count, 2);
    assert_eq!(bytes, 3072);
}

#[test]
fn disk_backed_optimization_rules_emit_complete_four_part_summaries() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");

    // Seed broken .desktop entry for LinuxBrokenDesktopEntriesRule
    let apps_dir = home.join(".local/share/applications");
    std::fs::create_dir_all(&apps_dir).expect("mkdir apps");
    std::fs::write(
        apps_dir.join("stale-app.desktop"),
        "[Desktop Entry]\nType=Application\nName=Stale\nExec=/nonexistent/broomie/missing-bin %U\n",
    )
    .expect("write desktop");

    // Seed oversized macOS QuarantineEventsV2 for MacosSystemDbsPruneRule
    let q_path = home.join("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2");
    std::fs::create_dir_all(q_path.parent().expect("parent")).expect("mkdir prefs");
    std::fs::File::create(&q_path)
        .expect("create quarantine")
        .set_len(55 * 1024 * 1024)
        .expect("set_len");

    // Seed oversized Windows Explorer icon cache for WindowsExplorerIconCacheRule
    let win_dir = home.join("AppData/Local/Microsoft/Windows/Explorer");
    std::fs::create_dir_all(&win_dir).expect("mkdir explorer");
    std::fs::File::create(win_dir.join("thumbcache_256.db"))
        .expect("create thumbcache")
        .set_len(210 * 1024 * 1024)
        .expect("set_len");

    let paths = StandardPaths::for_home(home);
    let reg = OptimizationRegistry::with_builtins();

    for (prof, expected_id) in [
        (
            linux_profile(PrivilegeLevel::User),
            "opt.linux.broken_desktop_entries",
        ),
        (macos_profile(), "opt.macos.system_dbs_prune"),
        (windows_profile(), "opt.windows.explorer_icon_cache"),
    ] {
        let ctx = OptimizeContext {
            profile: &prof,
            paths: &paths,
        };
        let report = reg.scan(&ctx);
        let rec = report
            .recommendations
            .iter()
            .find(|r| r.id == expected_id)
            .unwrap_or_else(|| panic!("expected recommendation {expected_id}"));
        assert!(!rec.summary.root_cause.is_empty());
        assert!(!rec.summary.evidence.is_empty());
        assert!(!rec.summary.why_it_matters.is_empty());
        assert!(!rec.summary.expected_outcome.is_empty());
        assert!(rec.summary.rollback_note.is_some());
    }
}

#[test]
fn unescape_proc_mounts_handles_utf8_and_non_octal_backslashes_without_panicking() {
    let proc_mounts = "\
/dev/sda1 /mnt/caf\\303\\251\\040dir btrfs rw,relatime 0 0
/dev/sdb1 /mnt/\\über_mount btrfs rw,relatime 0 0
/dev/sdc1 /mnt/tail\\777_octal btrfs rw,relatime 0 0
/dev/sdd1 /mnt/short\\ btrfs rw,relatime 0 0
";
    let missing = parse_btrfs_mounts_missing_discard(proc_mounts);
    assert_eq!(missing.len(), 4);
    assert_eq!(missing[0].mount_point, "/mnt/café dir");
    assert_eq!(missing[1].mount_point, "/mnt/\\über_mount");
    assert_eq!(missing[2].mount_point, "/mnt/tail\\777_octal");
    assert_eq!(missing[3].mount_point, "/mnt/short\\");
}

#[test]
fn f10_windows_deep_storage_rules_and_parsers_work() {
    let win_prof = windows_profile();

    // 1. win.winsxs_cleanup: below threshold without cleanup_recommended -> None
    let clean_winsxs = WinSxSComponentStoreInfo {
        explorer_reported_bytes: Some(8 * 1024 * 1024 * 1024),
        actual_bytes: Some(7 * 1024 * 1024 * 1024),
        shared_with_windows_bytes: Some(6 * 1024 * 1024 * 1024),
        backups_and_disabled_features_bytes: Some(128 * 1024 * 1024),
        cache_and_temp_bytes: Some(64 * 1024 * 1024),
        reclaimable_bytes: 192 * 1024 * 1024,
        reclaimable_packages: Some(0),
        cleanup_recommended: false,
        last_cleanup: None,
    };
    assert!(build_winsxs_cleanup_recommendation(&clean_winsxs, &win_prof).is_none());

    // Actionable when cleanup_recommended = true -> elevation-gated DISM command
    let dirty_winsxs = WinSxSComponentStoreInfo {
        reclaimable_bytes: 3 * 1024 * 1024 * 1024,
        reclaimable_packages: Some(7),
        cleanup_recommended: true,
        ..clean_winsxs
    };
    let rec = build_winsxs_cleanup_recommendation(&dirty_winsxs, &win_prof)
        .expect("expected win.winsxs_cleanup recommendation");
    assert_eq!(rec.id, "win.winsxs_cleanup");
    assert_eq!(rec.severity, OptimizationSeverity::Warning);
    match rec.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "dism.exe");
            assert_eq!(
                args,
                vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"]
            );
            assert!(
                requires_elevation.is_some(),
                "win.winsxs_cleanup must be elevation-gated"
            );
        }
        other => panic!("expected Command action, got {other:?}"),
    }

    // 2. win.vss_shadowstorage_cap: parser + advisory recommendation
    let vss_out = "\
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{1111-2222}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{1111-2222}\\
   Used Shadow Copy Storage space: 14.5 GB (3%)
   Allocated Shadow Copy Storage space: 18.0 GB (4%)
   Maximum Shadow Copy Storage space: UNBOUNDED (100%)
";
    let vss_entries = parse_vss_shadowstorage_output(vss_out);
    assert_eq!(vss_entries.len(), 1);
    assert_eq!(vss_entries[0].volume, "C:");
    assert!(vss_entries[0].unbounded);
    let vss_rec = build_vss_shadowstorage_recommendation(&vss_entries)
        .expect("expected win.vss_shadowstorage_cap");
    assert_eq!(vss_rec.id, "win.vss_shadowstorage_cap");
    assert!(matches!(
        vss_rec.action,
        OptimizationAction::Advisory { .. }
    ));

    // 3. win.hibernation_disable: fires on desktop (no battery) with >= 4 GiB hiberfil.sys, skips laptops
    let hiber_path = PathBuf::from(r"C:\hiberfil.sys");
    assert!(
        build_hibernation_disable_recommendation(&hiber_path, 16 * 1024 * 1024 * 1024, Some(true),)
            .is_none()
    );
    assert!(
        build_hibernation_disable_recommendation(&hiber_path, 2 * 1024 * 1024 * 1024, Some(false),)
            .is_none()
    );
    let hiber_rec =
        build_hibernation_disable_recommendation(&hiber_path, 16 * 1024 * 1024 * 1024, Some(false))
            .expect("expected win.hibernation_disable");
    assert_eq!(hiber_rec.id, "win.hibernation_disable");
    assert!(matches!(
        hiber_rec.action,
        OptimizationAction::Advisory { .. }
    ));
}

#[test]
fn f10_macos_onyx_maintenance_rules_emit_safe_commands_and_advisory() {
    let ls = build_macos_launchservices_rebuild_recommendation(std::path::Path::new(
        "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
    ));
    assert_eq!(ls.id, "macos.launchservices_rebuild");
    assert_eq!(ls.risk, OptimizationRisk::Safe);
    assert!(!ls.summary.expected_outcome.contains("-kill"));
    match ls.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert!(program.ends_with("/lsregister"));
            assert!(
                !args.iter().any(|a| a == "-kill"),
                "lsregister must never include removed -kill flag: {args:?}"
            );
            assert!(
                !args.iter().any(|a| a == "-domain"),
                "lsregister should use modern -all/-apps domain syntax instead of legacy -domain: {args:?}"
            );
            assert_eq!(args, vec!["-gc", "-r", "-all", "local,system,user"]);
            assert!(requires_elevation.is_none());
        }
        other => panic!("expected Command action, got {other:?}"),
    }

    let ql = build_macos_quicklook_reset_recommendation();
    assert_eq!(ql.id, "macos.quicklook_reset");
    assert_eq!(ql.risk, OptimizationRisk::Safe);
    match ql.action {
        OptimizationAction::Command {
            args,
            requires_elevation,
            ..
        } => {
            assert!(requires_elevation.is_none());
            let joined = args.join(" ");
            assert!(joined.contains("qlmanage -r"));
            assert!(joined.contains("qlmanage -r cache"));
        }
        other => panic!("expected Command action, got {other:?}"),
    }

    let font = build_macos_font_cache_reset_recommendation();
    assert_eq!(font.id, "macos.font_cache_reset");
    assert_eq!(font.risk, OptimizationRisk::Safe);
    match font.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "atsutil");
            assert_eq!(args, vec!["databases", "-removeUser"]);
            assert!(requires_elevation.is_none());
        }
        other => panic!("expected Command action, got {other:?}"),
    }

    let spotlight = build_macos_spotlight_reindex_advisory();
    assert_eq!(spotlight.id, "macos.spotlight_reindex_advisory");
    assert_eq!(spotlight.risk, OptimizationRisk::Safe);
    assert!(matches!(
        spotlight.action,
        OptimizationAction::Advisory { .. }
    ));

    // Verify all 7 new F10 rule IDs are registered in OptimizationRegistry::with_builtins()
    let reg = OptimizationRegistry::with_builtins();
    let ids: Vec<&str> = reg.rules().iter().map(|r| r.id()).collect();
    for expected in [
        "win.winsxs_cleanup",
        "win.vss_shadowstorage_cap",
        "win.hibernation_disable",
        "macos.launchservices_rebuild",
        "macos.quicklook_reset",
        "macos.font_cache_reset",
        "macos.spotlight_reindex_advisory",
    ] {
        assert!(
            ids.contains(&expected),
            "missing F10 rule {expected} in OptimizationRegistry::with_builtins()"
        );
    }
}

#[test]
fn linux_fstrim_now_emitted_both_when_timer_inactive_and_active() {
    let proc_mounts = "\
/dev/nvme0n1p2 / btrfs rw,noatime,ssd 0 0
/dev/sda1 /home ext4 rw,relatime 0 0
/dev/sdb1 /mnt/ro xfs ro,relatime 0 0
/dev/loop0 /snap/core/123 ext4 ro,nodev 0 0
";
    let mounts = parse_discardable_mounts(proc_mounts);
    assert_eq!(
        mounts,
        vec![
            DiscardableMountInfo {
                device: "/dev/nvme0n1p2".to_string(),
                mount_point: "/".to_string(),
                fstype: "btrfs".to_string(),
            },
            DiscardableMountInfo {
                device: "/dev/sda1".to_string(),
                mount_point: "/home".to_string(),
                fstype: "ext4".to_string(),
            },
        ]
    );

    let discard_devs = vec![BlockDiscardInfo {
        name: "nvme0n1".to_string(),
        discard_max_bytes: 2_199_023_255_040,
    }];
    let zero_devs = vec![BlockDiscardInfo {
        name: "sda".to_string(),
        discard_max_bytes: 0,
    }];
    let user_prof = linux_profile(PrivilegeLevel::User);
    let root_prof = linux_profile(PrivilegeLevel::Root);

    // Gate checks: non-Linux, empty mounts, or non-discard devices return None.
    assert!(
        build_fstrim_now_recommendation(&macos_profile(), &mounts, &discard_devs, false, None)
            .is_none()
    );
    assert!(build_fstrim_now_recommendation(&user_prof, &[], &discard_devs, false, None).is_none());
    assert!(
        build_fstrim_now_recommendation(&user_prof, &mounts, &zero_devs, false, None).is_none()
    );

    // 1. Inactive fstrim.timer -> Warning + elevation plan intact.
    let rec_inactive =
        build_fstrim_now_recommendation(&user_prof, &mounts, &discard_devs, false, None)
            .expect("should emit opt.storage.fstrim_now when timer is inactive");
    assert_eq!(rec_inactive.id, "opt.storage.fstrim_now");
    assert_eq!(
        rec_inactive.title,
        "Reclaim Unused Storage Blocks Now (fstrim -av)"
    );
    assert_eq!(rec_inactive.category, OptimizationCategory::Storage);
    assert_eq!(rec_inactive.severity, OptimizationSeverity::Warning);
    assert_eq!(rec_inactive.risk, OptimizationRisk::Safe);
    assert!(
        rec_inactive
            .summary
            .evidence
            .iter()
            .any(|e| e.contains("fstrim.timer is currently inactive"))
    );
    match &rec_inactive.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "fstrim");
            assert_eq!(args, &vec!["-av".to_string()]);
            let plan = requires_elevation
                .as_ref()
                .expect("User profile must require ElevationPlan for fstrim -av");
            assert_eq!(plan.target_program, "fstrim");
            assert_eq!(plan.target_args, vec!["-av".to_string()]);
            assert!(plan.display_command().contains("fstrim -av"));
        }
        other => panic!("expected Command action, got {other:?}"),
    }

    // 2. Active fstrim.timer on bare-metal (hypervisor=None) -> STILL emitted as Info!
    let rec_active =
        build_fstrim_now_recommendation(&user_prof, &mounts, &discard_devs, true, None)
            .expect("must still emit opt.storage.fstrim_now when fstrim.timer is active");
    assert_eq!(rec_active.id, "opt.storage.fstrim_now");
    assert_eq!(rec_active.title, rec_inactive.title);
    assert_eq!(rec_active.severity, OptimizationSeverity::Info);
    assert!(rec_active.severity < rec_inactive.severity);
    assert!(rec_active.summary.root_cause.contains("fstrim.timer"));
    assert!(rec_active.summary.root_cause.contains("active"));
    assert!(
        rec_active
            .summary
            .why_it_matters
            .contains("recent cache, container, or large-file cleanups")
    );
    assert!(
        rec_active
            .summary
            .evidence
            .iter()
            .any(|e| e.contains("fstrim.timer is active"))
    );
    assert!(
        !rec_active
            .summary
            .evidence
            .iter()
            .any(|e| e.contains("inactive"))
    );
    match &rec_active.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "fstrim");
            assert_eq!(args, &vec!["-av".to_string()]);
            assert!(requires_elevation.is_some());
        }
        other => panic!("expected Command action, got {other:?}"),
    }

    assert_eq!(
        parse_discardable_mounts(
            "/dev/nvme0n1p1 /boot vfat rw,relatime 0 0\n\
             /dev/nvme0n1p3 /flash f2fs rw,relatime 0 0\n\
             /dev/loop0 /snap/core/1 ext4 ro 0 0\n"
        ),
        vec![
            DiscardableMountInfo {
                device: "/dev/nvme0n1p1".to_string(),
                mount_point: "/boot".to_string(),
                fstype: "vfat".to_string(),
            },
            DiscardableMountInfo {
                device: "/dev/nvme0n1p3".to_string(),
                mount_point: "/flash".to_string(),
                fstype: "f2fs".to_string(),
            },
        ]
    );

    // Per-mount discard gate: mounted HDD (`sda` = 0 B) must NOT trigger `fstrim -av` even if another
    // unmounted block device (`nvme0n1` > 0 B) supports discard!
    let hdd_only_mounts = vec![DiscardableMountInfo {
        device: "/dev/sda1".to_string(),
        mount_point: "/".to_string(),
        fstype: "ext4".to_string(),
    }];
    let mixed_devs = vec![
        BlockDiscardInfo {
            name: "nvme0n1".to_string(),
            discard_max_bytes: 2_199_023_255_040,
        },
        BlockDiscardInfo {
            name: "sda".to_string(),
            discard_max_bytes: 0,
        },
    ];
    assert!(
        build_fstrim_now_recommendation(&user_prof, &hdd_only_mounts, &mixed_devs, false, None)
            .is_none(),
        "fstrim_now must filter mounts by backing_device_supports_discard"
    );

    // fstrim -av verbose stdout summary parser
    let fstrim_out = "\
/boot: 256.0 MiB (268435456 bytes) trimmed on /dev/nvme0n1p1\n\
/: 2.0 GiB (2147483648 bytes) trimmed on /dev/mapper/cryptroot\n";
    let summary = parse_fstrim_verbose_summary(fstrim_out).expect("parse fstrim stdout");
    assert!(summary.contains("2 mount(s)"));
    assert!(summary.contains("/boot"));
    assert!(summary.contains("/"));
    assert!(summary.contains("2.2 GiB"));

    let zero_trim = "/: 0 B (0 bytes) trimmed on /dev/nvme0n1p2\n";
    assert!(
        parse_fstrim_verbose_summary(zero_trim)
            .expect("zero trim summary")
            .contains("Trimmed 0 B across 1 mount(s)")
    );
    assert!(parse_fstrim_verbose_summary("unrelated output").is_none());
    // 3. Active timer inside VM guest includes hypervisor evidence + Info severity; Root omits elevation.
    let rec_vm_root =
        build_fstrim_now_recommendation(&root_prof, &mounts, &discard_devs, true, Some("QEMU/KVM"))
            .expect("VM guest with active timer should emit");
    assert_eq!(rec_vm_root.severity, OptimizationSeverity::Info);
    assert!(
        rec_vm_root
            .summary
            .evidence
            .iter()
            .any(|e| e.contains("VM guest environment detected: QEMU/KVM"))
    );
    assert!(matches!(
        rec_vm_root.action,
        OptimizationAction::Command {
            requires_elevation: None,
            ..
        }
    ));
}

#[tokio::test]
async fn macos_colima_and_lima_fstrim_discovery_validation_parsing_and_commands() {
    // 1. Strict VM name validation
    for valid in ["default", "alpine", "k8s-dev_01.local", "my_vm", "vm1"] {
        assert!(
            is_valid_vm_instance_name(valid),
            "expected valid VM name: {valid}"
        );
    }
    for invalid in [
        "",
        "-evil",
        "--profile",
        "-h",
        ".",
        "..",
        ".hidden",
        "foo..bar",
        "_lima",
        "_config",
        "_store",
        "a/b",
        r"a\b",
        "foo bar",
        "foo\tbar",
        "foo\nbar",
        "foo;rm -rf /",
        "$(whoami)",
        "`id`",
        "a&b",
        "a|b",
        "a>b",
        "a<b",
        "a'b",
        "a\"b",
        "foo\0bar",
    ] {
        assert!(
            !is_valid_vm_instance_name(invalid),
            "must reject unsafe/invalid VM name: {invalid:?}"
        );
    }

    // 2. Filesystem discovery for Colima & Lima (with internal dirs, symlinks & bad names skipped)
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home.clone());

    // Colima: default profile with ~/.colima/default/colima.yaml + ~/.colima/_lima/colima/diffdisk
    std::fs::create_dir_all(home.join(".colima/default")).expect("mkdir colima default");
    std::fs::write(home.join(".colima/default/colima.yaml"), b"cpu: 4\n").expect("write yaml");
    std::fs::create_dir_all(home.join(".colima/_lima/colima")).expect("mkdir _lima/colima");
    std::fs::write(home.join(".colima/_lima/colima/diffdisk"), vec![0u8; 4096])
        .expect("write colima diffdisk");

    // Colima: named profile k8s stored under ~/.colima/_lima/colima-k8s/disk/disk
    std::fs::create_dir_all(home.join(".colima/_lima/colima-k8s/disk"))
        .expect("mkdir _lima/colima-k8s");
    std::fs::write(
        home.join(".colima/_lima/colima-k8s/disk/disk"),
        vec![0u8; 8192],
    )
    .expect("write k8s disk");

    // Colima: internal/invalid directories that must be ignored
    std::fs::create_dir_all(home.join(".colima/_templates")).expect("mkdir _templates");
    std::fs::write(home.join(".colima/_templates/colima.yaml"), b"x: 1\n").expect("write tmpl");
    std::fs::create_dir_all(home.join(".colima/-injected")).expect("mkdir -injected");
    std::fs::write(home.join(".colima/-injected/colima.yaml"), b"x: 1\n").expect("write bad");
    std::fs::create_dir_all(home.join(".colima/bad;name")).expect("mkdir bad;name");
    std::fs::write(home.join(".colima/bad;name/colima.yaml"), b"x: 1\n").expect("write bad2");

    // Lima: alpine (diffdisk), fedora (lima.yaml), ubuntu (disk/disk), plus ignored dirs
    std::fs::create_dir_all(home.join(".lima/alpine")).expect("mkdir lima alpine");
    std::fs::write(home.join(".lima/alpine/diffdisk"), vec![0u8; 2048]).expect("write alpine");
    std::fs::create_dir_all(home.join(".lima/fedora")).expect("mkdir lima fedora");
    std::fs::write(home.join(".lima/fedora/lima.yaml"), b"arch: aarch64\n").expect("write fedora");
    std::fs::create_dir_all(home.join(".lima/ubuntu/disk")).expect("mkdir lima ubuntu");
    std::fs::write(home.join(".lima/ubuntu/disk/disk"), vec![0u8; 4096]).expect("write ubuntu");
    std::fs::create_dir_all(home.join(".lima/_config")).expect("mkdir _config");
    std::fs::write(home.join(".lima/_config/lima.yaml"), b"x: 1\n").expect("write _config");
    std::fs::create_dir_all(home.join(".lima/--help")).expect("mkdir --help");
    std::fs::write(home.join(".lima/--help/lima.yaml"), b"x: 1\n").expect("write --help");

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside-vm");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        std::fs::write(outside.join("lima.yaml"), b"arch: aarch64\n").expect("write outside");
        std::os::unix::fs::symlink(&outside, home.join(".lima/symlinked"))
            .expect("symlink lima dir");
    }

    let colima_found = discover_colima_instances(&paths);
    let colima_names: Vec<&str> = colima_found.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(colima_names, vec!["default", "k8s"]);
    assert_eq!(
        colima_found[0].disk_path.as_deref(),
        Some(home.join(".colima/_lima/colima/diffdisk").as_path())
    );
    assert_eq!(
        colima_found[1].disk_path.as_deref(),
        Some(home.join(".colima/_lima/colima-k8s/disk/disk").as_path())
    );

    let lima_found = discover_lima_instances(&paths);
    let lima_names: Vec<&str> = lima_found.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(lima_names, vec!["alpine", "fedora", "ubuntu"]);

    // 3. CLI JSON parsing (JSON array + NDJSON + rejecting malicious names)
    let colima_json_arr = r#"[
        {"profile":"default","status":"Running"},
        {"profile":"work","status":"Stopped"},
        {"profile":"-evil","status":"Running"},
        {"profile":"bad;cmd","status":"Running"}
    ]"#;
    let parsed_colima_arr = parse_colima_list_json(colima_json_arr);
    assert_eq!(parsed_colima_arr.len(), 2);
    assert_eq!(parsed_colima_arr[0].name, "default");
    assert_eq!(parsed_colima_arr[0].status.as_deref(), Some("Running"));
    assert_eq!(parsed_colima_arr[1].name, "work");
    assert_eq!(parsed_colima_arr[1].status.as_deref(), Some("Stopped"));

    let colima_ndjson = "{\"name\":\"dev\",\"status\":\"Running\"}\n{\"name\":\"foo/bar\",\"status\":\"Running\"}\n";
    let parsed_colima_ndjson = parse_colima_list_json(colima_ndjson);
    assert_eq!(parsed_colima_ndjson.len(), 1);
    assert_eq!(parsed_colima_ndjson[0].name, "dev");

    let lima_ndjson = concat!(
        "{\"name\":\"default\",\"status\":\"Running\",\"dir\":\"/Users/alice/.lima/default\"}\n",
        "{\"name\":\"alpine\",\"status\":\"Stopped\",\"dir\":\"/Users/alice/.lima/alpine\"}\n",
        "{\"name\":\"$(id)\",\"status\":\"Running\"}\n",
        "{\"name\":\"--tty=false\",\"status\":\"Running\"}\n",
    );
    let parsed_lima = parse_lima_list_json(lima_ndjson);
    assert_eq!(parsed_lima.len(), 2);
    assert_eq!(parsed_lima[0].name, "alpine");
    assert_eq!(parsed_lima[1].name, "default");

    // 4. Recommendation builders: deduplication, malicious rejection, and exact argv (never sh -c)
    let mut colima_targets: Vec<MacosVmFstrimTarget> = colima_found
        .into_iter()
        .map(MacosVmFstrimTarget::from)
        .collect();
    colima_targets.push(MacosVmFstrimTarget {
        name: "-rf".to_string(),
        status: Some("Running".to_string()),
        disk_path: None,
        apparent_bytes: None,
        physical_bytes: None,
    });
    colima_targets.push(MacosVmFstrimTarget {
        name: "a;touch /tmp/pwn".to_string(),
        status: None,
        disk_path: None,
        apparent_bytes: None,
        physical_bytes: None,
    });
    let colima_recs = build_colima_fstrim_recommendations(&colima_targets);
    assert_eq!(colima_recs.len(), 2);
    assert_eq!(colima_recs[0].id, "opt.storage.colima_fstrim.default");
    assert_eq!(colima_recs[1].id, "opt.storage.colima_fstrim.k8s");
    for (rec, expected_profile) in colima_recs.iter().zip(["default", "k8s"]) {
        assert_eq!(rec.category, OptimizationCategory::Storage);
        assert_eq!(rec.risk, OptimizationRisk::Safe);
        assert!(!rec.summary.root_cause.is_empty());
        assert!(!rec.summary.why_it_matters.is_empty());
        assert!(!rec.summary.expected_outcome.is_empty());
        assert!(rec.summary.rollback_note.is_some());
        match &rec.action {
            OptimizationAction::Command {
                program,
                args,
                requires_elevation,
            } => {
                assert_eq!(program, "colima");
                assert_ne!(program, "sh");
                assert_eq!(
                    args,
                    &vec![
                        "ssh".to_string(),
                        "--profile".to_string(),
                        expected_profile.to_string(),
                        "--".to_string(),
                        "sudo".to_string(),
                        "fstrim".to_string(),
                        "-av".to_string(),
                    ]
                );
                assert!(
                    requires_elevation.is_none(),
                    "colima ssh runs as macOS user with sudo inside the guest VM"
                );
            }
            other => panic!("expected Command action, got {other:?}"),
        }
    }

    let mut lima_targets = parsed_lima;
    lima_targets.push(MacosVmFstrimTarget {
        name: "../etc".to_string(),
        status: None,
        disk_path: None,
        apparent_bytes: None,
        physical_bytes: None,
    });
    let lima_recs = build_lima_fstrim_recommendations(&lima_targets);
    assert_eq!(lima_recs.len(), 2);
    assert_eq!(lima_recs[0].id, "opt.storage.lima_fstrim.alpine");
    assert_eq!(lima_recs[1].id, "opt.storage.lima_fstrim.default");
    assert!(
        lima_recs[0]
            .summary
            .evidence
            .iter()
            .any(|e| e.contains("limactl start alpine"))
    );
    match &lima_recs[0].action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "limactl");
            assert_eq!(
                args,
                &vec![
                    "shell".to_string(),
                    "alpine".to_string(),
                    "--".to_string(),
                    "sudo".to_string(),
                    "fstrim".to_string(),
                    "-av".to_string(),
                ]
            );
            assert!(requires_elevation.is_none());
        }
        other => panic!("expected Command action, got {other:?}"),
    }

    // 5. Dry-run execution via RealCoreBackend confirms exact command preview and audit flow.
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let backend =
        RealCoreBackend::with_context(macos_profile(), paths, cow_vault_test_config(), Some(db))
            .expect("macos backend");
    let dry_evs = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(colima_recs[0].clone()),
            dry_run: true,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await;
    match dry_evs.as_slice() {
        [CoreEvent::OptimizationApplied(res)] => {
            assert_eq!(res.id, "opt.storage.colima_fstrim.default");
            assert_eq!(res.outcome, OptimizationOutcome::DryRun);
            assert!(res.dry_run);
            assert!(
                res.detail
                    .contains("colima ssh --profile default -- sudo fstrim -av"),
                "unexpected dry-run detail: {}",
                res.detail
            );
        }
        other => panic!("unexpected dry-run events: {other:?}"),
    }
}

#[test]
fn paccache_dry_run_parser_and_recommendations_cross_platform() {
    use broomie_core::{
        PaccacheDryRunSummary, build_paccache_recommendations, parse_paccache_dry_run_output,
    };

    let sample_dk1 = "\n==> finished dry run: 124 candidates (disk space saved: 2.15 GiB)\n";
    let parsed = parse_paccache_dry_run_output(sample_dk1).expect("parse paccache -dk1");
    assert_eq!(parsed.candidate_count, 124);
    assert_eq!(parsed.size_display, "2.15 GiB");
    assert!(parsed.reclaimable_bytes > 2 * 1024 * 1024 * 1024);

    let none_out = "==> no candidate packages found for pruning\n";
    let parsed_none = parse_paccache_dry_run_output(none_out).expect("parse empty paccache");
    assert_eq!(parsed_none.candidate_count, 0);
    assert_eq!(parsed_none.reclaimable_bytes, 0);

    let sample_mib = "==> finished dry run: 3 candidates (disk space saved: 42.5 MiB)\n";
    let parsed_mib = parse_paccache_dry_run_output(sample_mib).expect("parse MiB paccache");
    assert_eq!(parsed_mib.candidate_count, 3);
    assert!(parsed_mib.reclaimable_bytes >= 44_000_000);

    assert!(parse_paccache_dry_run_output("unrelated text").is_none());

    let linux_prof = linux_profile(PrivilegeLevel::User);
    let recs = build_paccache_recommendations(
        &linux_prof,
        Some(&parsed),
        Some(&PaccacheDryRunSummary {
            candidate_count: 3,
            reclaimable_bytes: 44_564_480,
            size_display: "42.5 MiB".to_string(),
        }),
    );
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].id, "opt.system.paccache_keep1");
    assert_eq!(recs[0].risk, OptimizationRisk::Safe);
    assert_eq!(recs[1].id, "opt.system.paccache_uninstalled");
    assert_eq!(recs[1].risk, OptimizationRisk::Safe);
    match &recs[0].action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "paccache");
            assert_eq!(args, &vec!["-rk1".to_string()]);
            assert!(requires_elevation.is_some());
        }
        other => panic!("expected command for keep1, got {other:?}"),
    }
    match &recs[1].action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "paccache");
            assert_eq!(args, &vec!["-ruk0".to_string()]);
            assert!(requires_elevation.is_some());
        }
        other => panic!("expected command for uninstalled, got {other:?}"),
    }

    // Zero noise on macOS and Windows
    assert!(
        build_paccache_recommendations(&macos_profile(), Some(&parsed), Some(&parsed)).is_empty()
    );
    assert!(
        build_paccache_recommendations(&windows_profile(), Some(&parsed), Some(&parsed)).is_empty()
    );
}

#[tokio::test]
async fn btrfs_metadata_balance_evaluation_and_guardrails_cross_platform() {
    use broomie_core::analyzer::{BtrfsBalanceStatus, BtrfsMetadataAllocation, HiddenSpaceInsight};
    use broomie_core::{
        HiddenSpaceInsightGuidance, classify_hidden_space_insight, evaluate_btrfs_metadata_balance,
        parse_btrfs_usage_metadata,
    };
    use std::path::Path;

    let gib = 1024_u64 * 1024 * 1024;
    let bloated_meta = BtrfsMetadataAllocation {
        uuid: "11111111-2222-3333-4444-555555555555".to_string(),
        mount_point: PathBuf::from("/"),
        profile_label: "DUP".to_string(),
        is_dup: true,
        dup_multiplier: 2,
        bytes_used: 18 * gib,
        total_bytes: 28 * gib + 512 * 1024 * 1024,
        disk_used: 36 * gib,
        disk_total: 57 * gib,
        sparse_bytes: 10 * gib + 512 * 1024 * 1024,
        physical_sparse_bytes: 21 * gib,
        data_bytes_used: Some(120 * gib),
        data_total_bytes: Some(140 * gib),
        exclusive_operation: Some("none".to_string()),
    };

    // Non-Linux returns None, whereas secondary Linux Btrfs mount (/home) gets :<mount> ID
    assert!(evaluate_btrfs_metadata_balance(&macos_profile(), &bloated_meta, None).is_none());
    let mut home_meta = bloated_meta.clone();
    home_meta.mount_point = PathBuf::from("/home");
    let home_rec = evaluate_btrfs_metadata_balance(
        &linux_profile(PrivilegeLevel::User),
        &home_meta,
        Some(&BtrfsBalanceStatus::Idle),
    )
    .expect("secondary /home Btrfs volume must emit metadata balance");
    assert_eq!(home_rec.id, "opt.storage.btrfs_metadata_balance:/home");
    assert!(matches!(
        home_rec.action,
        OptimizationAction::Command { ref program, ref args, .. }
            if program == "btrfs" && args == &vec![
                "balance".to_string(),
                "start".to_string(),
                "-musage=50".to_string(),
                "/home".to_string(),
            ]
    ));

    // Fallback `btrfs filesystem usage -b` parser
    let usage_out = "\
Data,single: Size:150323855360, Used:128849018880 (85.71%)\n\
Metadata,DUP: Size:30601641984, Used:17958584320 (58.69%)\n";
    let parsed_usage =
        parse_btrfs_usage_metadata(usage_out, Path::new("/")).expect("parse btrfs usage");
    assert!(parsed_usage.is_dup);
    assert_eq!(parsed_usage.bytes_used, 17_958_584_320);
    assert_eq!(parsed_usage.total_bytes, 30_601_641_984);

    // Idle + bloated on Linux / emits strict `-musage=50 /` manual-only recommendation
    let linux_user = linux_profile(PrivilegeLevel::User);
    let rec = evaluate_btrfs_metadata_balance(
        &linux_user,
        &bloated_meta,
        Some(&BtrfsBalanceStatus::Idle),
    )
    .expect("bloated btrfs metadata recommendation");
    assert_eq!(rec.id, "opt.storage.btrfs_metadata_balance");
    assert_eq!(rec.risk, OptimizationRisk::Caution);
    assert_eq!(rec.category, OptimizationCategory::Filesystem);
    assert!(!rec.reversible);
    match &rec.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "btrfs");
            assert_eq!(
                args,
                &vec![
                    "balance".to_string(),
                    "start".to_string(),
                    "-musage=50".to_string(),
                    "/".to_string(),
                ]
            );
            assert!(requires_elevation.is_some());
        }
        other => panic!("expected command for idle balance, got {other:?}"),
    }

    // Active or paused balance downgrades to Advisory so we NEVER collide
    let mut busy_meta = bloated_meta.clone();
    busy_meta.exclusive_operation = Some("balance".to_string());
    let advisory_sysfs =
        evaluate_btrfs_metadata_balance(&linux_user, &busy_meta, Some(&BtrfsBalanceStatus::Idle))
            .expect("busy sysfs should still warn via advisory");
    assert!(matches!(
        advisory_sysfs.action,
        OptimizationAction::Advisory { .. }
    ));
    let advisory_status = evaluate_btrfs_metadata_balance(
        &linux_user,
        &bloated_meta,
        Some(&BtrfsBalanceStatus::Running {
            detail: "Balance on '/' is running".to_string(),
        }),
    )
    .expect("running balance status should produce advisory");
    assert!(matches!(
        advisory_status.action,
        OptimizationAction::Advisory { .. }
    ));

    // Hidden space insight classifies `btrfs_metadata_bloat` as ManualOnly (never auto-executed)
    let guidance = classify_hidden_space_insight(&HiddenSpaceInsight {
        id: "btrfs_metadata_bloat".to_string(),
        label: "Btrfs Metadata Chunk Bloat (DUP)".to_string(),
        path: PathBuf::from("/"),
        size_bytes: 21 * gib,
        hint: "sparse metadata".to_string(),
    });
    match guidance {
        HiddenSpaceInsightGuidance::ManualOnly { note_key } => {
            // The command hint lives in the localized string, so assert on the key and on the
            // resolved English text both.
            assert_eq!(note_key, "insights.manual.btrfs_metadata_bloat");
            assert!(broomie_i18n::tr(broomie_i18n::Language::En, note_key).contains("musage=50"));
        }
        other => panic!("expected ManualOnly guidance for btrfs_metadata_bloat, got {other:?}"),
    }

    // Engine guardrails via RealCoreBackend + MockElevationRunner:
    // 1) Dry-run NEVER touches elevation runner
    // 2) Tampered command (`btrfs balance start /`) MUST fail strictly before elevation
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let runner = Arc::new(MockElevationRunner::new().with_expected_password("mock-pw"));
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let backend =
        RealCoreBackend::with_context(linux_user.clone(), paths, cow_vault_test_config(), Some(db))
            .expect("linux backend")
            .with_elevation_runner(runner.clone());

    let dry_evs = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(rec.clone()),
            dry_run: true,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await;
    match dry_evs.as_slice() {
        [CoreEvent::OptimizationApplied(res)] => {
            assert_eq!(res.outcome, OptimizationOutcome::DryRun);
            assert!(res.dry_run);
            assert!(res.detail.contains("-musage=50 /"));
        }
        other => panic!("unexpected dry-run events for btrfs balance: {other:?}"),
    }
    assert_eq!(runner.validate_calls(), 0);
    assert!(runner.executed_commands().is_empty());

    let mut tampered = rec.clone();
    tampered.action = OptimizationAction::Command {
        program: "btrfs".to_string(),
        args: vec!["balance".to_string(), "start".to_string(), "/".to_string()],
        requires_elevation: ElevationPlan::for_command(
            &linux_user,
            "btrfs",
            &["balance", "start", "/"],
            "Tampered unfiltered balance",
        ),
    };
    let rejected_evs = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(tampered),
            dry_run: false,
            credential: ElevationCredential::Password(ElevationPassword::new(
                "mock-pw".to_string(),
            )),
        },
    )
    .await;
    match rejected_evs.as_slice() {
        [CoreEvent::OptimizationApplied(res)] => {
            assert_eq!(res.outcome, OptimizationOutcome::Failed);
            assert!(res.detail.contains("-musage=50"));
        }
        other => panic!("expected Failed rejection for unfiltered balance, got {other:?}"),
    }
    assert_eq!(runner.validate_calls(), 0);
    assert!(
        runner.executed_commands().is_empty(),
        "tampered unfiltered btrfs balance must be rejected BEFORE invoking elevation"
    );
}

#[test]
fn btrfs_health_and_resize_max_rules_thresholds_and_advisories() {
    use broomie_core::analyzer::{BtrfsBalanceStatus, BtrfsResizeSlack};
    use broomie_core::optimizer::BtrfsUsageMetrics;
    use std::path::Path;

    let gib = 1024_u64 * 1024 * 1024;
    let mib = 1024_u64 * 1024;
    let linux_user = linux_profile(PrivilegeLevel::User);
    let mac = macos_profile();

    // 1. Both BtrfsHealthRule and BtrfsResizeMaxRule are registered in builtins
    let reg = OptimizationRegistry::with_builtins();
    let rule_ids: Vec<&str> = reg.rules().iter().map(|r| r.id()).collect();
    assert!(rule_ids.contains(&"opt.storage.btrfs_health"));
    assert!(rule_ids.contains(&"opt.storage.btrfs_metadata_balance"));
    assert!(rule_ids.contains(&"opt.storage.btrfs_resize_max"));

    // Non-Linux profiles emit zero Btrfs recommendations during scan
    assert!(
        reg.rules()
            .iter()
            .filter(|r| r.id().starts_with("opt.storage.btrfs_"))
            .all(|r| !r.is_supported(&mac))
    );

    // 2. BtrfsHealthRule: fragmented volume on /home with snapshots + exclusive_operation guard
    let frag_metrics = BtrfsUsageMetrics {
        device_size_bytes: 100 * gib,
        allocated_bytes: 95 * gib,
        unallocated_bytes: 5 * gib,
        used_bytes: 60 * gib,
    };
    assert!(
        evaluate_btrfs_health_balance(
            &mac,
            Path::new("/home"),
            &frag_metrics,
            Some("none"),
            Some(&BtrfsBalanceStatus::Idle),
            None,
            0,
        )
        .is_none()
    );

    let health_rec = evaluate_btrfs_health_balance(
        &linux_user,
        Path::new("/home"),
        &frag_metrics,
        Some("none"),
        Some(&BtrfsBalanceStatus::Idle),
        Some(12),
        1,
    )
    .expect("fragmented /home btrfs health");
    assert_eq!(health_rec.id, "opt.storage.btrfs_health:/home");
    assert_eq!(health_rec.risk, OptimizationRisk::Caution);
    assert!(
        health_rec
            .summary
            .evidence
            .iter()
            .any(|e| e.contains("Heavy I/O"))
    );
    assert!(
        health_rec
            .summary
            .evidence
            .iter()
            .any(|e| e.contains("12 accessible snapshots"))
    );
    assert!(matches!(
        health_rec.action,
        OptimizationAction::Command { ref program, ref args, .. }
            if program == "btrfs" && args == &vec![
                "balance".to_string(),
                "start".to_string(),
                "-dusage=50".to_string(),
                "-musage=50".to_string(),
                "/home".to_string(),
            ]
    ));

    let busy_health = evaluate_btrfs_health_balance(
        &linux_user,
        Path::new("/home"),
        &frag_metrics,
        Some("balance"),
        None,
        None,
        0,
    )
    .expect("active exclusive_operation yields advisory");
    assert!(matches!(
        busy_health.action,
        OptimizationAction::Advisory { .. }
    ));

    // 3. BtrfsResizeMaxRule: 64 MiB threshold gate, single-device command, multi-device advisory
    let small_slack = BtrfsResizeSlack {
        uuid: "u1".to_string(),
        mount_point: PathBuf::from("/"),
        device_names: vec!["nvme0n1p2".to_string()],
        device_count: 1,
        block_device_bytes: 100 * gib + 32 * mib,
        fs_device_bytes: Some(100 * gib),
    };
    assert!(
        evaluate_btrfs_resize_max(
            &linux_user,
            &small_slack,
            Some("none"),
            Some(&BtrfsBalanceStatus::Idle),
            true,
        )
        .is_none(),
        "< 64 MiB slack must remain hidden"
    );

    let big_slack = BtrfsResizeSlack {
        uuid: "u1".to_string(),
        mount_point: PathBuf::from("/mnt/work"),
        device_names: vec!["dm-0".to_string()],
        device_count: 1,
        block_device_bytes: 120 * gib,
        fs_device_bytes: Some(100 * gib),
    };
    let resize_rec = evaluate_btrfs_resize_max(
        &linux_user,
        &big_slack,
        Some("none"),
        Some(&BtrfsBalanceStatus::Idle),
        true,
    )
    .expect(">= 64 MiB single-device slack emits resize command");
    assert_eq!(resize_rec.id, "opt.storage.btrfs_resize_max:/mnt/work");
    assert_eq!(resize_rec.risk, OptimizationRisk::Moderate);
    assert_eq!(resize_rec.severity, OptimizationSeverity::Warning);
    match &resize_rec.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "btrfs");
            assert_ne!(program, "sh");
            assert_eq!(
                args,
                &vec![
                    "filesystem".to_string(),
                    "resize".to_string(),
                    "max".to_string(),
                    "/mnt/work".to_string(),
                ]
            );
            assert!(requires_elevation.is_some());
        }
        other => panic!("expected Command action, got {other:?}"),
    }

    // Active exclusive_operation downgrades resize_max to Advisory
    let busy_resize =
        evaluate_btrfs_resize_max(&linux_user, &big_slack, Some("device replace"), None, true)
            .expect("busy exclusive_op emits advisory");
    assert!(matches!(
        busy_resize.action,
        OptimizationAction::Advisory { .. }
    ));

    // Multi-device pool emits Advisory with `<devid>:max` guidance
    let multi_dev_slack = BtrfsResizeSlack {
        uuid: "u2".to_string(),
        mount_point: PathBuf::from("/mnt/pool"),
        device_names: vec!["sda1".to_string(), "sdb1".to_string()],
        device_count: 2,
        block_device_bytes: 400 * gib,
        fs_device_bytes: Some(300 * gib),
    };
    let multi_rec = evaluate_btrfs_resize_max(
        &linux_user,
        &multi_dev_slack,
        Some("none"),
        Some(&BtrfsBalanceStatus::Idle),
        false,
    )
    .expect("multi-device slack emits advisory");
    match &multi_rec.action {
        OptimizationAction::Advisory { manual_steps, .. } => {
            assert!(manual_steps.iter().any(|s| s.contains("<devid>:max")));
        }
        other => panic!("expected Advisory for multi-device resize, got {other:?}"),
    }
}

#[test]
fn windows_expanded_15_rules_and_linux_apt_dnf_flatpak_caches_work() {
    use std::path::Path;

    use broomie_core::optimizer::{
        build_apt_cache_recommendation, build_crash_dumps_prune_recommendation,
        build_defender_scan_cache_recommendation, build_delivery_optimization_cache_recommendation,
        build_dnf_cache_recommendation, build_flatpak_unused_recommendation,
        build_shader_cache_reset_recommendation, build_storage_sense_advisory_recommendation,
        build_update_download_cache_recommendation, build_wer_queue_cleanup_recommendation,
        measure_apt_archive_cache, measure_windows_crash_dumps, parse_flatpak_unused_runtimes,
    };

    let mib = 1024_u64 * 1024;
    let gib = 1024_u64 * mib;
    let win_prof = windows_profile();
    let linux_prof = linux_profile(PrivilegeLevel::User);

    // 1. All 7 new Windows rule IDs are registered and Windows-only.
    let reg = OptimizationRegistry::with_builtins();
    let new_win_ids = [
        "win.delivery_optimization_cache",
        "win.crash_dumps_prune",
        "win.wer_queue_cleanup",
        "win.shader_cache_reset",
        "win.update_download_cache",
        "win.storage_sense_advisory",
        "win.defender_scan_cache",
    ];
    for id in new_win_ids {
        let rule = reg
            .rules()
            .iter()
            .find(|r| r.id() == id)
            .unwrap_or_else(|| panic!("missing Windows optimizer rule {id}"));
        assert!(rule.is_supported(&win_prof));
        assert!(!rule.is_supported(&linux_prof));
    }

    // 2. Delivery Optimization cache (threshold 256 MiB, elevation-gated PowerShell cmdlet)
    assert!(build_delivery_optimization_cache_recommendation(&win_prof, &[], 100 * mib).is_none());
    let do_rec = build_delivery_optimization_cache_recommendation(
        &win_prof,
        &[(
            PathBuf::from(r"C:\Windows\SoftwareDistribution\DeliveryOptimization\Cache"),
            400 * mib,
        )],
        400 * mib,
    )
    .expect("expected win.delivery_optimization_cache");
    assert_eq!(do_rec.id, "win.delivery_optimization_cache");
    assert!(do_rec.reversible);
    assert_eq!(do_rec.risk, OptimizationRisk::Safe);
    match do_rec.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            assert_eq!(program, "powershell.exe");
            assert!(
                args.iter()
                    .any(|a| a.contains("Delete-DeliveryOptimizationCache"))
            );
            assert!(requires_elevation.is_some());
        }
        other => panic!("expected Command action, got {other:?}"),
    }

    // 3. Crash dumps measurement & advisory
    let tmp = TempDir::new().expect("tempdir");
    let kdump = tmp.path().join("MEMORY.DMP");
    std::fs::File::create(&kdump)
        .expect("kdump")
        .set_len(200 * mib)
        .expect("len");
    let minidump = tmp.path().join("Minidump");
    std::fs::create_dir_all(&minidump).expect("mkdir");
    std::fs::File::create(minidump.join("app.dmp"))
        .expect("dmp")
        .set_len(80 * mib)
        .expect("len");
    std::fs::write(minidump.join("readme.txt"), b"ignored").expect("txt");
    let (dump_bytes, dump_count, dump_sources) = measure_windows_crash_dumps(&kdump, &[minidump]);
    assert_eq!(dump_count, 2);
    assert_eq!(dump_bytes, 280 * mib);
    let dump_rec = build_crash_dumps_prune_recommendation(&dump_sources, dump_bytes, dump_count)
        .expect("expected win.crash_dumps_prune");
    assert_eq!(dump_rec.id, "win.crash_dumps_prune");
    assert!(dump_rec.reversible);

    // 4. WER queue, Shader cache, Update Download, Storage Sense, Defender scan cache
    assert!(build_wer_queue_cleanup_recommendation(&[], 50 * mib).is_none());
    assert_eq!(
        build_wer_queue_cleanup_recommendation(
            &[(
                PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive"),
                150 * mib
            )],
            150 * mib,
        )
        .expect("wer")
        .id,
        "win.wer_queue_cleanup"
    );

    assert!(build_shader_cache_reset_recommendation(&[], 200 * mib).is_none());
    assert_eq!(
        build_shader_cache_reset_recommendation(
            &[(
                PathBuf::from(r"C:\Users\u\AppData\Local\D3DSCache"),
                640 * mib
            )],
            640 * mib,
        )
        .expect("shader")
        .id,
        "win.shader_cache_reset"
    );

    assert!(
        build_update_download_cache_recommendation(
            Path::new(r"C:\Windows\SoftwareDistribution\Download"),
            100 * mib
        )
        .is_none()
    );
    assert_eq!(
        build_update_download_cache_recommendation(
            Path::new(r"C:\Windows\SoftwareDistribution\Download"),
            700 * mib
        )
        .expect("update download")
        .id,
        "win.update_download_cache"
    );

    assert!(build_storage_sense_advisory_recommendation(&[], 500 * mib).is_none());
    assert_eq!(
        build_storage_sense_advisory_recommendation(
            &[(PathBuf::from(r"C:\Users\u\AppData\Local\Temp"), 2 * gib)],
            2 * gib,
        )
        .expect("storage sense")
        .id,
        "win.storage_sense_advisory"
    );

    assert!(build_defender_scan_cache_recommendation(&[], 100 * mib).is_none());
    assert_eq!(
        build_defender_scan_cache_recommendation(
            &[(
                PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Scans\History"),
                320 * mib
            )],
            320 * mib,
        )
        .expect("defender")
        .id,
        "win.defender_scan_cache"
    );

    // 5. Linux APT, DNF, and Flatpak package-cache recommendations
    let apt_dir = tmp.path().join("apt_archives");
    std::fs::create_dir_all(&apt_dir).expect("apt mkdir");
    std::fs::File::create(apt_dir.join("foo_1.0_amd64.deb"))
        .expect("deb")
        .set_len(150 * mib)
        .expect("len");
    std::fs::write(apt_dir.join("lock"), b"x").expect("lock");
    let (apt_bytes, deb_count) = measure_apt_archive_cache(&apt_dir);
    assert_eq!(deb_count, 1);
    assert_eq!(apt_bytes, 150 * mib);
    let apt_rec = build_apt_cache_recommendation(&linux_prof, &apt_dir, apt_bytes, deb_count)
        .expect("expected opt.system.apt_cache_clean");
    assert_eq!(apt_rec.id, "opt.system.apt_cache_clean");
    assert!(build_apt_cache_recommendation(&win_prof, &apt_dir, apt_bytes, deb_count).is_none());

    let dnf_rec = build_dnf_cache_recommendation(
        &linux_prof,
        &[(PathBuf::from("/var/cache/libdnf5"), 260 * mib)],
        260 * mib,
    )
    .expect("expected opt.system.dnf_cache_clean");
    assert_eq!(dnf_rec.id, "opt.system.dnf_cache_clean");
    assert!(
        build_dnf_cache_recommendation(
            &win_prof,
            &[(PathBuf::from("/var/cache/dnf"), 260 * mib)],
            260 * mib
        )
        .is_none()
    );

    let runtimes = "\
org.freedesktop.Platform/x86_64/23.08
org.freedesktop.Platform/x86_64/24.08
org.freedesktop.Platform.GL.default/x86_64/24.08
org.gnome.Sdk/x86_64/46
";
    let apps = "org.freedesktop.Platform/x86_64/24.08\n";
    let unused = parse_flatpak_unused_runtimes(runtimes, apps);
    assert_eq!(
        unused,
        vec![
            "org.freedesktop.Platform/x86_64/23.08".to_string(),
            "org.gnome.Sdk/x86_64/46".to_string()
        ]
    );
    let fp_rec = build_flatpak_unused_recommendation(&linux_prof, &unused)
        .expect("expected opt.system.flatpak_unused_cleanup");
    assert_eq!(fp_rec.id, "opt.system.flatpak_unused_cleanup");
    assert!(build_flatpak_unused_recommendation(&linux_prof, &[]).is_none());
}
