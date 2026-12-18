#![allow(clippy::expect_used)]

use std::cell::RefCell;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

use broomie_core::analyzer::{
    BasketItem, FileVisualCategory, MachineBundle, UniversalUpgradeCandidate, UpgradeDecision,
    UpgradePlan, UpgradePlanItem, UpgradePolicy,
};
use broomie_core::daemon::server::{is_background_job_allowed, is_mutating_command};
use broomie_core::platform::{
    ElevationTool, LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
};
use broomie_core::recovery::{
    DdrescueOptions, LostPartitionStatus, PartitionDiscoverySource, PreMutationSnapshotProvider,
    RecoveryScanConfig, RecoverySourceKind, ScanCategories, ScanMode,
};
use broomie_core::storage::StorageDb;
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    DiagnosticLevel, MockCoreBackend, RealCoreBackend, SafetyError,
    execute_universal_upgrade_plan_with_runner, record_diagnostic,
};
#[cfg(unix)]
use broomie_core::{DiagnosticLogStore, TracingDiagnosticLayer};
use chrono::{Duration as ChronoDuration, Utc};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tracing_subscriber::prelude::*;

fn linux_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "v050-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    }
}

fn cow_vault_test_config() -> BroomieConfig {
    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cfg
}

async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(64);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .expect("backend command should succeed");
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir parent");
    }
    std::fs::write(path, data).expect("write test file");
}

fn build_synthetic_lost_fat32_disk_img() -> Vec<u8> {
    let mut disk = vec![0u8; 512 * 1024];
    let fat_off = 64 * 1024usize;
    let fat_len = 64 * 1024usize;
    let p = &mut disk[fat_off..fat_off + fat_len];
    p[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes per sector
    p[13] = 1; // sectors per cluster
    p[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved sectors
    p[16] = 1; // num FATs
    p[32..36].copy_from_slice(&128u32.to_le_bytes()); // total sectors
    p[36..40].copy_from_slice(&8u32.to_le_bytes()); // fat_sz_32
    p[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
    p[71..82].copy_from_slice(b"DOCS_FAT   ");
    p[82..90].copy_from_slice(b"FAT32   ");
    p[510] = 0x55;
    p[511] = 0xAA;

    // FAT entry cluster 2 = EOC
    let f_off = 32 * 512;
    p[f_off + 8..f_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    // Root dir at cluster 2 (data_off = 40 * 512)
    let root_off = 40 * 512;
    let payload = b"Recovered from virtual ScanLostPartition inside lost FAT32 partition!";
    let file_off = root_off + 512; // cluster 3
    p[file_off..file_off + payload.len()].copy_from_slice(payload);

    // Deleted short 8.3 entry in root dir: `\xE5OST    TXT` at cluster 3
    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(b"\xE5OST    TXT");
    ent[11] = 0x20;
    ent[26..28].copy_from_slice(&3u16.to_le_bytes());
    ent[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    p[root_off..root_off + 32].copy_from_slice(&ent);

    disk
}

#[test]
fn v050_config_defaults_backward_compat_roundtrip_and_debug() {
    let default_cfg = BroomieConfig::default();
    assert!(default_cfg.pinned_packages.is_empty());
    assert_eq!(default_cfg.min_release_age_days, 0);
    assert!(!default_cfg.pre_upgrade_snapshot);
    assert!(!default_cfg.enable_packet_bandwidth_probe);

    // Legacy TOML missing all v0.5.0 fields must deserialize cleanly with defaults.
    let legacy_toml = r#"
idle_days = 21
runaway_cpu_percent = 85.0
"#;
    let tmp = TempDir::new().expect("tempdir");
    let legacy_path = tmp.path().join("legacy.toml");
    std::fs::write(&legacy_path, legacy_toml).expect("write legacy toml");
    let loaded = BroomieConfig::load_from(&legacy_path).expect("load legacy toml");
    assert_eq!(loaded.idle_days, 21);
    assert!(loaded.pinned_packages.is_empty());
    assert_eq!(loaded.min_release_age_days, 0);
    assert!(!loaded.pre_upgrade_snapshot);
    assert!(!loaded.enable_packet_bandwidth_probe);

    // Roundtrip with populated v0.5.0 fields + Debug output check
    let custom = BroomieConfig {
        pinned_packages: vec!["openssl".to_string(), "brew:node".to_string()],
        min_release_age_days: 7,
        pre_upgrade_snapshot: true,
        enable_packet_bandwidth_probe: true,
        ..BroomieConfig::default()
    };

    let paths = StandardPaths::for_home(tmp.path().join("home"));
    custom.save(&paths).expect("save config");
    let reloaded = BroomieConfig::load_or_default(&paths).expect("reload config");
    assert_eq!(reloaded.pinned_packages, custom.pinned_packages);
    assert_eq!(reloaded.min_release_age_days, 7);
    assert!(reloaded.pre_upgrade_snapshot);
    assert!(reloaded.enable_packet_bandwidth_probe);

    let dbg = format!("{reloaded:?}");
    assert!(dbg.contains("pinned_packages"));
    assert!(dbg.contains("min_release_age_days: 7"));
    assert!(dbg.contains("pre_upgrade_snapshot: true"));
    assert!(dbg.contains("enable_packet_bandwidth_probe: true"));
}

#[test]
fn v050_universal_upgrade_executor_enforces_decisions_safety_dry_run_snapshot_and_audit() {
    let now = Utc::now();
    let plan = UpgradePlan {
        generated_at: now,
        policy: UpgradePolicy {
            pinned_packages: vec!["openssl".to_string()],
            min_release_age_days: 5,
            pre_upgrade_snapshot: true,
            included_managers: Vec::new(),
            excluded_managers: vec!["npm".to_string()],
            ..Default::default()
        },
        checked_managers: vec![
            "brew".into(),
            "cargo".into(),
            "npm".into(),
            "sparkle".into(),
        ],
        items: vec![
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "brew".into(),
                    name: "ripgrep".into(),
                    current_version: "14.1.0".into(),
                    latest_version: "14.1.1".into(),
                    update_command: "brew upgrade ripgrep".into(),
                    argv: vec!["brew".into(), "upgrade".into(), "ripgrep".into()],
                    released_at: Some(now - ChronoDuration::days(10)),
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::Ready,
            },
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "brew".into(),
                    name: "openssl".into(),
                    current_version: "3.3.0".into(),
                    latest_version: "3.4.0".into(),
                    update_command: "brew upgrade openssl".into(),
                    argv: vec!["brew".into(), "upgrade".into(), "openssl".into()],
                    released_at: Some(now - ChronoDuration::days(10)),
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::SkippedPinned,
            },
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "cargo".into(),
                    name: "bat".into(),
                    current_version: "0.24.0".into(),
                    latest_version: "0.25.0".into(),
                    update_command: "cargo install-update bat".into(),
                    argv: vec!["cargo".into(), "install-update".into(), "bat".into()],
                    released_at: Some(now - ChronoDuration::days(1)),
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::SkippedCooldown {
                    age_days: 1,
                    required_days: 5,
                },
            },
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "npm".into(),
                    name: "eslint".into(),
                    current_version: "9.0.0".into(),
                    latest_version: "9.1.0".into(),
                    update_command: "npm install -g eslint@latest".into(),
                    argv: vec![
                        "npm".into(),
                        "install".into(),
                        "-g".into(),
                        "eslint@latest".into(),
                    ],
                    released_at: Some(now - ChronoDuration::days(10)),
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::SkippedFiltered,
            },
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "sparkle".into(),
                    name: "Raycast".into(),
                    current_version: "1.80.0".into(),
                    latest_version: "1.81.0".into(),
                    update_command: "open \"https://example.com/Raycast.dmg\"".into(),
                    argv: Vec::new(),
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::ManualOnly {
                    reason: "Sparkle GUI update".into(),
                },
            },
            // Tampered Ready item with shell injection in package name
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "brew".into(),
                    name: "foo; rm -rf /".into(),
                    current_version: "1.0".into(),
                    latest_version: "2.0".into(),
                    update_command: "brew upgrade foo".into(),
                    argv: vec!["brew".into(), "upgrade".into(), "foo".into()],
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::Ready,
            },
            // Tampered Ready item trying to spawn `sh -c`
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "brew".into(),
                    name: "fd".into(),
                    current_version: "1.0".into(),
                    latest_version: "2.0".into(),
                    update_command: "sh -c evil".into(),
                    argv: vec!["sh".into(), "-c".into(), "evil".into()],
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::Ready,
            },
        ],
        ready_count: 3,
        skipped_pinned_count: 1,
        skipped_version_count: 0,
        skipped_cooldown_count: 1,
        manual_only_count: 1,
    };

    let db = StorageDb::open_in_memory().expect("in-memory db");
    let cancel = CancellationToken::new();

    // 1. Dry-run: never invokes runner and never writes audit records.
    let dry_calls: RefCell<Vec<(String, Vec<String>)>> = RefCell::new(Vec::new());
    let dry_res = execute_universal_upgrade_plan_with_runner(
        &plan,
        true,
        Some(&db),
        &cancel,
        |prog, args| {
            dry_calls.borrow_mut().push((
                prog.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            Ok("ok".to_string())
        },
    );
    assert!(dry_res.dry_run);
    assert!(
        dry_calls.borrow().is_empty(),
        "dry_run must not spawn commands"
    );
    assert_eq!(dry_res.attempted, 1);
    assert_eq!(dry_res.succeeded, 1);
    assert_eq!(dry_res.failed, 0);
    assert_eq!(dry_res.skipped, 6);
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    assert!(
        dry_res
            .snapshot
            .as_ref()
            .is_some_and(|s| !s.attempted && s.succeeded),
        "dry_run snapshot should be advisory/simulated"
    );
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(
        dry_res
            .snapshot
            .as_ref()
            .is_some_and(|s| !s.attempted && !s.succeeded && s.provider == "none"),
        "dry_run snapshot on Windows/other OS should be advisory unavailable"
    );
    assert!(
        db.list_audit_logs(50).expect("list audits").is_empty(),
        "dry_run must not write audit rows"
    );

    // 2. Live execution with snapshot hook failing (unprivileged advisory) + 1 Ready item running.
    let live_calls: RefCell<Vec<(String, Vec<String>)>> = RefCell::new(Vec::new());
    let live_res = execute_universal_upgrade_plan_with_runner(
        &plan,
        false,
        Some(&db),
        &cancel,
        |prog, args| {
            live_calls.borrow_mut().push((
                prog.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            if prog == "tmutil" || prog == "snapper" {
                return Err("permission denied (unprivileged host)".to_string());
            }
            Ok("Upgraded ripgrep 14.1.0 -> 14.1.1".to_string())
        },
    );
    assert!(!live_res.dry_run);
    assert_eq!(live_res.attempted, 1);
    assert_eq!(live_res.succeeded, 1);
    assert_eq!(live_res.failed, 0);
    assert_eq!(live_res.skipped, 6);

    let snap = live_res.snapshot.expect("snapshot hook ran");
    assert!(
        !snap.succeeded,
        "failed snapshot must be recorded without crashing upgrade"
    );
    assert!(snap.detail.contains("advisory") || snap.detail.contains("unavailable"));

    let calls = live_calls.borrow();
    assert!(
        calls
            .iter()
            .any(|(prog, args)| prog == "brew" && args == &["upgrade", "ripgrep"]),
        "Ready item must execute via direct argv"
    );
    assert!(
        !calls.iter().any(|(prog, _)| prog == "sh"),
        "Shell binary must never be spawned"
    );
    assert!(
        !calls
            .iter()
            .any(|(_, args)| args.iter().any(|a| a.contains("openssl")
                || a.contains("bat")
                || a.contains("eslint")
                || a.contains("foo"))),
        "Skipped/unsafe items must never be spawned"
    );

    // Verify outcomes preserve clear skipped_reason
    assert!(live_res.outcomes[0].succeeded);
    assert!(
        live_res.outcomes[1]
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.contains("pinned"))
    );
    assert!(
        live_res.outcomes[2]
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.contains("cooldown"))
    );
    assert!(
        live_res.outcomes[3]
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.contains("filtered"))
    );
    assert!(
        live_res.outcomes[4]
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.contains("Manual"))
    );
    assert!(
        live_res.outcomes[5]
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.contains("unsafe"))
    );
    assert!(
        live_res.outcomes[6]
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.contains("shell"))
    );

    // Verify SQLite audit log recorded only the executed Ready upgrade
    let audits = db.list_audit_logs(50).expect("list audits");
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].cleaner_id, "upgrade.brew");
    assert_eq!(audits[0].path, "brew:ripgrep");
    assert_eq!(audits[0].deletion_mode, "Upgrade");
    assert_eq!(audits[0].outcome, "Upgraded");

    // 3. Universal dev managers (bun, npm, pnpm, yarn, go, rustup, uv, deno) execute safely via direct argv
    let dev_plan = UpgradePlan {
        generated_at: now,
        policy: UpgradePolicy::default(),
        checked_managers: vec![
            "bun".into(),
            "npm".into(),
            "pnpm".into(),
            "yarn".into(),
            "go".into(),
            "rustup".into(),
            "uv".into(),
        ],
        items: vec![
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "bun".into(),
                    name: "@j178/prek".into(),
                    current_version: "0.5.9".into(),
                    latest_version: "0.6.0".into(),
                    update_command: "bun update -g --latest @j178/prek".into(),
                    argv: vec![
                        "bun".into(),
                        "update".into(),
                        "-g".into(),
                        "--latest".into(),
                        "@j178/prek".into(),
                    ],
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::Ready,
            },
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "go".into(),
                    name: "golang.org/x/tools/gopls".into(),
                    current_version: "v0.16.1".into(),
                    latest_version: "v0.17.0".into(),
                    update_command: "go install golang.org/x/tools/gopls@latest".into(),
                    argv: vec![
                        "go".into(),
                        "install".into(),
                        "golang.org/x/tools/gopls@latest".into(),
                    ],
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::Ready,
            },
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "yarn".into(),
                    name: "typescript".into(),
                    current_version: "5.4.5".into(),
                    latest_version: "5.5.2".into(),
                    update_command: "yarn global upgrade typescript".into(),
                    argv: vec![
                        "yarn".into(),
                        "global".into(),
                        "upgrade".into(),
                        "typescript".into(),
                    ],
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::Ready,
            },
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "rustup".into(),
                    name: "stable-aarch64-apple-darwin".into(),
                    current_version: "1.82.0".into(),
                    latest_version: "1.83.0".into(),
                    update_command: "rustup update stable-aarch64-apple-darwin".into(),
                    argv: vec![
                        "rustup".into(),
                        "update".into(),
                        "stable-aarch64-apple-darwin".into(),
                    ],
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::Ready,
            },
            // Reject leading-slash local path injection
            UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "go".into(),
                    name: "/tmp/evil".into(),
                    current_version: "0.1.0".into(),
                    latest_version: "0.2.0".into(),
                    update_command: "go install /tmp/evil@latest".into(),
                    argv: vec!["go".into(), "install".into(), "/tmp/evil@latest".into()],
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: Default::default(),
                },
                decision: UpgradeDecision::Ready,
            },
        ],
        ready_count: 5,
        skipped_pinned_count: 0,
        skipped_version_count: 0,
        skipped_cooldown_count: 0,
        manual_only_count: 0,
    };
    let dev_calls: RefCell<Vec<(String, Vec<String>)>> = RefCell::new(Vec::new());
    let dev_res = execute_universal_upgrade_plan_with_runner(
        &dev_plan,
        false,
        None,
        &cancel,
        |prog, args| {
            dev_calls.borrow_mut().push((
                prog.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            Ok("ok".to_string())
        },
    );
    assert_eq!(dev_res.attempted, 4);
    assert_eq!(dev_res.succeeded, 4);
    assert_eq!(dev_res.skipped, 1);
    assert!(
        dev_calls
            .borrow()
            .iter()
            .any(|(p, a)| p == "go" && a == &["install", "golang.org/x/tools/gopls@latest"])
    );
    assert!(
        dev_calls
            .borrow()
            .iter()
            .any(|(p, a)| p == "bun" && a == &["update", "-g", "--latest", "@j178/prek"])
    );
}

#[tokio::test]
async fn v050_clean_collector_basket_enforces_safety_guard_and_read_only() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let ssh_dir = home.join(".ssh");
    let ssh_key = ssh_dir.join("id_ed25519");
    write_file(&ssh_key, b"PRIVATE KEY DO NOT DELETE");
    let staged_file = home.join("Downloads/old_archive.tar.gz");
    write_file(&staged_file, b"archive bytes");

    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open_in_memory().expect("in-memory db");

    // 1. Read-only backend must reject CleanCollectorBasket
    let ro_backend = RealCoreBackend::with_context(
        linux_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("ro backend")
    .with_read_only(true);
    let (tx, _rx) = mpsc::channel(8);
    let ro_err = ro_backend
        .execute(
            CoreCommand::CleanCollectorBasket {
                items: vec![BasketItem {
                    path: staged_file.clone(),
                    size_bytes: 13,
                    is_dir: false,
                    category: FileVisualCategory::Archive,
                }],
                mode: DeletionMode::DryRun,
                allow_nested_project_markers: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("read-only backend must reject CleanCollectorBasket");
    assert!(ro_err.to_string().contains("read-only"));

    // 2. Real backend refuses `.ssh` via SafetyGuard
    let rw_backend =
        RealCoreBackend::with_context(linux_profile(), paths, cow_vault_test_config(), Some(db))
            .expect("rw backend");
    let (tx, _rx) = mpsc::channel(8);
    let ssh_err = rw_backend
        .execute(
            CoreCommand::CleanCollectorBasket {
                items: vec![BasketItem {
                    path: ssh_key.clone(),
                    size_bytes: 23,
                    is_dir: false,
                    category: FileVisualCategory::Other,
                }],
                mode: DeletionMode::Trash,
                allow_nested_project_markers: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("SafetyGuard must refuse ~/.ssh");
    assert!(
        matches!(
            ssh_err,
            BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
        ),
        "expected ProtectedPath, got {ssh_err:?}"
    );
    assert!(ssh_key.exists(), ".ssh key must remain untouched");

    // 3. Dry-run CleanCollectorBasket succeeds with SafetyGuard and records audit
    let dry_evs = dispatch(
        &rw_backend,
        CoreCommand::CleanCollectorBasket {
            items: vec![BasketItem {
                path: staged_file.clone(),
                size_bytes: 13,
                is_dir: false,
                category: FileVisualCategory::Archive,
            }],
            mode: DeletionMode::DryRun,
            allow_nested_project_markers: false,
        },
    )
    .await;
    let summary = dry_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted");
    assert_eq!(summary.succeeded_count, 1);
    assert_eq!(summary.outcomes[0].outcome, "DryRun");
    assert!(staged_file.exists());

    // 4. Trash mode CleanCollectorBasket delegates through SafetyGuard & SQLite audit log
    let trash_evs = dispatch(
        &rw_backend,
        CoreCommand::CleanCollectorBasket {
            items: vec![BasketItem {
                path: staged_file.clone(),
                size_bytes: 13,
                is_dir: false,
                category: FileVisualCategory::Archive,
            }],
            mode: DeletionMode::Trash,
            allow_nested_project_markers: false,
        },
    )
    .await;
    let trash_sum = trash_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted Trash");
    assert_eq!(trash_sum.mode, DeletionMode::Trash);
    if trash_sum.succeeded_count == 1 {
        assert!(!staged_file.exists());
        assert_eq!(trash_sum.outcomes[0].outcome, "Trashed");
    } else {
        assert_eq!(trash_sum.outcomes[0].outcome, "Failed");
    }
    let audit_evs = dispatch(&rw_backend, CoreCommand::ListAuditLogs { limit: 20 }).await;
    let audits = audit_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AuditLogsReady(logs) => Some(logs),
            _ => None,
        })
        .expect("AuditLogsReady");
    assert!(
        audits
            .iter()
            .any(|a| a.cleaner_id == "space_lens_basket" && a.deletion_mode == "Trash"),
        "expected SQLite audit record for space_lens_basket Trash clean"
    );

    // 5. MockCoreBackend handles CleanCollectorBasket cleanly
    let mock = MockCoreBackend::new();
    let mock_evs = dispatch(
        &mock,
        CoreCommand::CleanCollectorBasket {
            items: vec![BasketItem {
                path: PathBuf::from("/home/mock-user/Downloads/big.iso"),
                size_bytes: 4096,
                is_dir: false,
                category: FileVisualCategory::Archive,
            }],
            mode: DeletionMode::Trash,
            allow_nested_project_markers: false,
        },
    )
    .await;
    let mock_sum = mock_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("mock CleanCompleted");
    assert_eq!(mock_sum.mode, DeletionMode::Trash);
    assert_eq!(mock_sum.succeeded_count, 1);
}

#[tokio::test]
async fn v050_ddrescue_lost_partitions_and_scan_lost_partition_real_and_mock() {
    let tmp = TempDir::new().expect("tempdir");
    let src_dir = tmp.path().join("src");
    let dst_dir = tmp.path().join("dst");
    std::fs::create_dir_all(&src_dir).expect("mkdir src");
    std::fs::create_dir_all(&dst_dir).expect("mkdir dst");

    let img_fixture = src_dir.join("lost_fat32.img");
    let disk_bytes = build_synthetic_lost_fat32_disk_img();
    std::fs::write(&img_fixture, &disk_bytes).expect("write disk fixture");

    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let ro_backend = RealCoreBackend::with_context(
        linux_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("ro backend")
    .with_read_only(true);
    let rw_backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), None)
            .expect("rw backend");

    let rescue_img = dst_dir.join("rescued.img");
    let rescue_map = dst_dir.join("rescued.mapfile");

    // CreateDdrescueImage rejected on read-only backend
    let (tx, _rx) = mpsc::channel(8);
    let ro_dd_err = ro_backend
        .execute(
            CoreCommand::CreateDdrescueImage {
                source_path: img_fixture.clone(),
                image_path: rescue_img.clone(),
                mapfile_path: rescue_map.clone(),
                options: DdrescueOptions {
                    allow_unknown_destination: true,
                    ..DdrescueOptions::default()
                },
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("CreateDdrescueImage must fail on read-only backend");
    assert!(ro_dd_err.to_string().contains("read-only"));

    // CreateDdrescueImage enforces Different-Volume Destination Guard on same filesystem
    let (tx, _rx) = mpsc::channel(8);
    let same_drive_err = rw_backend
        .execute(
            CoreCommand::CreateDdrescueImage {
                source_path: img_fixture.clone(),
                image_path: rescue_img.clone(),
                mapfile_path: rescue_map.clone(),
                options: DdrescueOptions {
                    allow_unknown_destination: true,
                    ..DdrescueOptions::default()
                },
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("CreateDdrescueImage must reject same-drive destination");
    assert!(
        matches!(
            same_drive_err,
            BroomieError::Recovery(
                broomie_core::recovery::RecoveryError::SameDriveDestination { .. }
            )
        ),
        "expected SameDriveDestination, got {same_drive_err:?}"
    );

    // If a separate writable mount exists (e.g. /dev/shm vs disk or /tmp vs workspace target),
    // verify full end-to-end CreateDdrescueImage on RealCoreBackend as well.
    let mut separate_candidates = vec![PathBuf::from("/dev/shm")];
    if let Some(workspace_target) = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("target"))
    {
        separate_candidates.push(workspace_target);
    }
    if let Some(sep_parent) = separate_candidates.into_iter().find(|cand| {
        cand.is_dir()
            && matches!(
                broomie_core::recovery::check_destination(&img_fixture, cand),
                broomie_core::recovery::DestinationCheck::Separate
            )
    }) && let Ok(sep_tmp) = tempfile::Builder::new()
        .prefix("broomie-ddrescue-test-")
        .tempdir_in(sep_parent)
    {
        let sep_img = sep_tmp.path().join("rescued.img");
        let sep_map = sep_tmp.path().join("rescued.mapfile");
        let dd_evs = dispatch(
            &rw_backend,
            CoreCommand::CreateDdrescueImage {
                source_path: img_fixture.clone(),
                image_path: sep_img.clone(),
                mapfile_path: sep_map.clone(),
                options: DdrescueOptions {
                    allow_unknown_destination: true,
                    ..DdrescueOptions::default()
                },
            },
        )
        .await;
        assert!(
            dd_evs
                .iter()
                .any(|ev| matches!(ev, CoreEvent::DdrescueProgress(_))),
            "expected DdrescueProgress events"
        );
        let dd_summary = dd_evs
            .iter()
            .find_map(|ev| match ev {
                CoreEvent::DdrescueCompleted(s) => Some(s),
                _ => None,
            })
            .expect("DdrescueCompleted");
        assert!(dd_summary.completed);
        assert_eq!(dd_summary.bytes_rescued, disk_bytes.len() as u64);
        assert!(sep_img.exists());
        assert!(sep_map.exists());
    }

    // SearchLostPartitions works strictly read-only
    let lp_evs = dispatch(
        &ro_backend,
        CoreCommand::SearchLostPartitions {
            source_path: img_fixture.clone(),
        },
    )
    .await;
    let lp_report = lp_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LostPartitionsReady(r) => Some(r),
            _ => None,
        })
        .expect("LostPartitionsReady");
    assert_eq!(lp_report.partitions.len(), 1);
    let part = &lp_report.partitions[0];
    assert_eq!(part.filesystem, "FAT32");
    assert_eq!(part.status, LostPartitionStatus::DeletedOrLost);
    assert_eq!(
        part.scheme_source,
        PartitionDiscoverySource::FilesystemSignatureScan
    );

    // ScanLostPartition works strictly read-only and emits standard RecoveryScanCompleted stream
    let scan_evs = dispatch(
        &ro_backend,
        CoreCommand::ScanLostPartition {
            source_path: img_fixture.clone(),
            partition_offset: part.start_offset,
            partition_length: part.size_bytes,
            config: Box::new(RecoveryScanConfig {
                source_path: img_fixture.clone(),
                source_kind: RecoverySourceKind::Image,
                mode: ScanMode::UnusedOnly,
                categories: ScanCategories::all(),
                max_candidates: None,
                max_file_size: None,
                include_resident_data: true,
            }),
            unlocked_session_id: None,
        },
    )
    .await;
    assert!(
        scan_evs
            .iter()
            .any(|ev| matches!(ev, CoreEvent::RecoveryScanProgress { .. }))
    );
    assert!(
        scan_evs
            .iter()
            .any(|ev| matches!(ev, CoreEvent::RecoveryCandidateFound { .. }))
    );
    let scan_summary = scan_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary),
            _ => None,
        })
        .expect("RecoveryScanCompleted");
    assert_eq!(scan_summary.filesystem, "FAT32");
    assert!(!scan_summary.candidates.is_empty());

    // MockCoreBackend coverage for all 3 recovery commands
    let mock = MockCoreBackend::new();
    let mock_dd = dispatch(
        &mock,
        CoreCommand::CreateDdrescueImage {
            source_path: PathBuf::from("/dev/mock0"),
            image_path: PathBuf::from("/tmp/mock_dd.img"),
            mapfile_path: PathBuf::from("/tmp/mock_dd.map"),
            options: DdrescueOptions::default(),
        },
    )
    .await;
    assert!(
        mock_dd
            .iter()
            .any(|e| matches!(e, CoreEvent::DdrescueCompleted(_)))
    );

    let mock_lp = dispatch(
        &mock,
        CoreCommand::SearchLostPartitions {
            source_path: PathBuf::from("/dev/mock0"),
        },
    )
    .await;
    assert!(
        mock_lp
            .iter()
            .any(|e| matches!(e, CoreEvent::LostPartitionsReady(_)))
    );

    let mock_scan = dispatch(
        &mock,
        CoreCommand::ScanLostPartition {
            source_path: PathBuf::from("/dev/mock0"),
            partition_offset: 1_048_576,
            partition_length: 8 * 1024 * 1024,
            config: Box::new(RecoveryScanConfig {
                source_path: PathBuf::from("/dev/mock0"),
                source_kind: RecoverySourceKind::Image,
                mode: ScanMode::UnusedOnly,
                categories: ScanCategories::all(),
                max_candidates: None,
                max_file_size: None,
                include_resident_data: true,
            }),
            unlocked_session_id: None,
        },
    )
    .await;
    assert!(
        mock_scan
            .iter()
            .any(|e| matches!(e, CoreEvent::RecoveryScanCompleted { .. }))
    );
}

#[tokio::test]
async fn v050_telemetry_bundle_space_lens_and_upgrade_commands_real_and_mock() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);

    let rw_backend = RealCoreBackend::with_context(
        linux_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("rw backend");
    let ro_backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), None)
            .expect("ro backend")
            .with_read_only(true);

    // InspectVolumeSpaceBreakdown (Real)
    let vs_evs = dispatch(
        &ro_backend,
        CoreCommand::InspectVolumeSpaceBreakdown {
            root: tmp.path().to_path_buf(),
            scanned_bytes: 12_345,
            cloud_apparent_bytes: 67_890,
        },
    )
    .await;
    let vs = vs_evs
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::VolumeSpaceBreakdownReady(b) => Some(b),
            _ => None,
        })
        .expect("VolumeSpaceBreakdownReady");
    assert_eq!(vs.scanned_bytes, 12_345);
    assert_eq!(vs.cloud_placeholder_apparent_bytes, 67_890);

    // SampleProcessBandwidth (repeated calls exercise stateful BandwidthSampler)
    let bw1 = dispatch(
        &ro_backend,
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: Some(false),
        },
    )
    .await;
    assert!(matches!(
        bw1.as_slice(),
        [CoreEvent::ProcessBandwidthReady(_)]
    ));
    let bw2 = dispatch(
        &ro_backend,
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: None,
        },
    )
    .await;
    assert!(matches!(
        bw2.as_slice(),
        [CoreEvent::ProcessBandwidthReady(_)]
    ));

    // SampleDeepSensors & ProfileBootTime
    let ds_evs = dispatch(&ro_backend, CoreCommand::SampleDeepSensors).await;
    assert!(matches!(
        ds_evs.as_slice(),
        [CoreEvent::DeepSensorsReady(_)]
    ));
    let boot_evs = dispatch(&ro_backend, CoreCommand::ProfileBootTime).await;
    assert!(matches!(
        boot_evs.as_slice(),
        [CoreEvent::BootProfileReady(_)]
    ));

    // ExportMachineBundle: out_path: None allowed on read-only; out_path: Some(_) rejected on read-only
    let ro_mem_bundle = dispatch(
        &ro_backend,
        CoreCommand::ExportMachineBundle { out_path: None },
    )
    .await;
    assert!(matches!(
        ro_mem_bundle.as_slice(),
        [CoreEvent::MachineBundleReady {
            saved_path: None,
            ..
        }]
    ));

    let bundle_path = tmp.path().join("bundle/baseline.json");
    let (tx, _rx) = mpsc::channel(8);
    let ro_write_err = ro_backend
        .execute(
            CoreCommand::ExportMachineBundle {
                out_path: Some(bundle_path.clone()),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("ExportMachineBundle with out_path must fail on read-only");
    assert!(ro_write_err.to_string().contains("read-only"));

    // ExportMachineBundle with out_path writes JSON atomically, then DiffMachineBundles compares against synthetic baseline
    let rw_bundle_evs = dispatch(
        &rw_backend,
        CoreCommand::ExportMachineBundle {
            out_path: Some(bundle_path.clone()),
        },
    )
    .await;
    assert!(matches!(
        rw_bundle_evs.as_slice(),
        [CoreEvent::MachineBundleReady {
            saved_path: Some(_),
            ..
        }]
    ));
    assert!(bundle_path.is_file());

    let baseline = MachineBundle {
        schema_version: 1,
        exported_at: Utc::now() - ChronoDuration::days(1),
        os: "linux:arch".to_string(),
        arch: "x86_64".to_string(),
        hostname: "baseline".to_string(),
        managers: vec!["synthetic".to_string()],
        packages: vec![broomie_core::analyzer::BundlePackageEntry {
            manager: "synthetic".to_string(),
            name: "removed-pkg".to_string(),
            version: "1.0.0".to_string(),
        }],
        sparkle_apps: Vec::new(),
    };
    let baseline_path = tmp.path().join("bundle/synthetic_baseline.json");
    std::fs::write(
        &baseline_path,
        serde_json::to_vec_pretty(&baseline).expect("serialize baseline"),
    )
    .expect("write baseline");
    let diff_evs = dispatch(
        &ro_backend,
        CoreCommand::DiffMachineBundles { baseline_path },
    )
    .await;
    let diff = diff_evs
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::MachineBundleDiffReady(d) => Some(d),
            _ => None,
        })
        .expect("MachineBundleDiffReady");
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].name, "removed-pkg");

    // MockCoreBackend coverage for all remaining v0.5.0 commands
    let mock = MockCoreBackend::new();
    let mock_vs = dispatch(
        &mock,
        CoreCommand::InspectVolumeSpaceBreakdown {
            root: PathBuf::from("/"),
            scanned_bytes: 1000,
            cloud_apparent_bytes: 500,
        },
    )
    .await;
    assert!(matches!(
        mock_vs.as_slice(),
        [CoreEvent::VolumeSpaceBreakdownReady(_)]
    ));

    let mock_plan_evs = dispatch(
        &mock,
        CoreCommand::PlanUniversalUpgrade {
            policy_override: Some(UpgradePolicy {
                pinned_packages: vec!["ripgrep".to_string()],
                min_release_age_days: 5,
                pre_upgrade_snapshot: true,
                included_managers: Vec::new(),
                excluded_managers: Vec::new(),
                ..Default::default()
            }),
        },
    )
    .await;
    let mock_plan = mock_plan_evs
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::UniversalUpgradePlanReady(p) => Some(p),
            _ => None,
        })
        .expect("UniversalUpgradePlanReady");
    assert_eq!(mock_plan.skipped_pinned_count, 1);
    assert_eq!(mock_plan.skipped_cooldown_count, 1);
    assert_eq!(mock_plan.manual_only_count, 1);

    let mock_apply_evs = dispatch(
        &mock,
        CoreCommand::ApplyUniversalUpgrade {
            plan: mock_plan,
            dry_run: true,
        },
    )
    .await;
    assert!(matches!(
        mock_apply_evs.as_slice(),
        [CoreEvent::UniversalUpgradeApplied(_)]
    ));

    let mock_bundle = dispatch(&mock, CoreCommand::ExportMachineBundle { out_path: None }).await;
    assert!(matches!(
        mock_bundle.as_slice(),
        [CoreEvent::MachineBundleReady { .. }]
    ));

    let mock_diff = dispatch(
        &mock,
        CoreCommand::DiffMachineBundles {
            baseline_path: PathBuf::from("/tmp/mock-baseline.json"),
        },
    )
    .await;
    assert!(matches!(
        mock_diff.as_slice(),
        [CoreEvent::MachineBundleDiffReady(_)]
    ));

    let mock_bw = dispatch(
        &mock,
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: Some(true),
        },
    )
    .await;
    assert!(matches!(
        mock_bw.as_slice(),
        [CoreEvent::ProcessBandwidthReady(_)]
    ));

    let mock_ds = dispatch(&mock, CoreCommand::SampleDeepSensors).await;
    assert!(matches!(
        mock_ds.as_slice(),
        [CoreEvent::DeepSensorsReady(_)]
    ));

    let mock_boot = dispatch(&mock, CoreCommand::ProfileBootTime).await;
    assert!(matches!(
        mock_boot.as_slice(),
        [CoreEvent::BootProfileReady(_)]
    ));
}

#[test]
fn v050_daemon_background_job_allowlist_and_mutating_classification() {
    let allowed_cmds = [
        CoreCommand::InspectVolumeSpaceBreakdown {
            root: PathBuf::from("/"),
            scanned_bytes: 0,
            cloud_apparent_bytes: 0,
        },
        CoreCommand::PlanUniversalUpgrade {
            policy_override: None,
        },
        CoreCommand::ExportMachineBundle { out_path: None },
        CoreCommand::DiffMachineBundles {
            baseline_path: PathBuf::from("/tmp/base.json"),
        },
        CoreCommand::SearchLostPartitions {
            source_path: PathBuf::from("/tmp/disk.img"),
        },
        CoreCommand::ScanLostPartition {
            source_path: PathBuf::from("/tmp/disk.img"),
            partition_offset: 0,
            partition_length: 4096,
            config: Box::new(RecoveryScanConfig {
                source_path: PathBuf::from("/tmp/disk.img"),
                source_kind: RecoverySourceKind::Image,
                mode: ScanMode::UnusedOnly,
                categories: ScanCategories::all(),
                max_candidates: None,
                max_file_size: None,
                include_resident_data: true,
            }),
            unlocked_session_id: None,
        },
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: None,
        },
        CoreCommand::SampleDeepSensors,
        CoreCommand::ProfileBootTime,
    ];
    for cmd in &allowed_cmds {
        assert!(
            is_background_job_allowed(cmd),
            "read-only command should be allowed as background job: {cmd:?}"
        );
        assert!(
            !is_mutating_command(cmd),
            "read-only command should not be marked mutating: {cmd:?}"
        );
    }

    let empty_plan = UpgradePlan {
        generated_at: Utc::now(),
        policy: UpgradePolicy::default(),
        checked_managers: Vec::new(),
        items: Vec::new(),
        ready_count: 0,
        skipped_pinned_count: 0,
        skipped_version_count: 0,
        skipped_cooldown_count: 0,
        manual_only_count: 0,
    };
    let ddrescue_cmd = CoreCommand::CreateDdrescueImage {
        source_path: PathBuf::from("/tmp/src.img"),
        image_path: PathBuf::from("/tmp/dst.img"),
        mapfile_path: PathBuf::from("/tmp/dst.map"),
        options: DdrescueOptions::default(),
    };
    assert!(is_background_job_allowed(&ddrescue_cmd));
    assert!(is_mutating_command(&ddrescue_cmd));

    let rejected_cmds = [
        CoreCommand::CleanCollectorBasket {
            items: Vec::new(),
            mode: DeletionMode::Trash,
            allow_nested_project_markers: false,
        },
        CoreCommand::ApplyUniversalUpgrade {
            plan: Box::new(empty_plan),
            dry_run: true,
        },
        CoreCommand::ExportMachineBundle {
            out_path: Some(PathBuf::from("/tmp/bundle.json")),
        },
    ];
    for cmd in &rejected_cmds {
        assert!(
            !is_background_job_allowed(cmd),
            "mutating command must be rejected as background job: {cmd:?}"
        );
        assert!(
            is_mutating_command(cmd),
            "mutating command must be classified mutating: {cmd:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn v050_unix_daemon_rapid_probe_drop_logs_zero_accept_warnings_and_serves_valid_clients() {
    use broomie_core::daemon::transport::DaemonListener;
    use broomie_core::{ClientKind, DaemonEndpoint, DaemonServer, DaemonServerConfig};

    let tmp = TempDir::new().expect("tempdir");
    let sock_dir = tmp.path().join("sock");
    let sock_path = sock_dir.join("probe.sock");
    let lock_path = sock_dir.join("probe.lock");

    // 1. Direct DaemonListener::accept() test: rapid connect-and-drop probes do not break accept,
    //    and a valid UnixStream connects & passes peer UID validation.
    let endpoint = DaemonEndpoint {
        socket_path: sock_path.clone(),
        lock_path: lock_path.clone(),
    };
    let mut listener = DaemonListener::bind(&endpoint)
        .await
        .expect("bind listener");
    let sock_for_probes = sock_path.clone();
    let probe_task = tokio::spawn(async move {
        for _ in 0..8 {
            if let Ok(s) = std::os::unix::net::UnixStream::connect(&sock_for_probes) {
                drop(s);
            }
        }
        tokio::net::UnixStream::connect(&sock_for_probes)
            .await
            .expect("valid client connect")
    });
    let accepted = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("accept timeout")
        .expect("valid client must be accepted cleanly");
    let client_stream = probe_task.await.expect("probe task join");
    drop(client_stream);
    drop(accepted);
    drop(listener);

    // 2. Full DaemonServer::serve() with scoped DiagnosticLogStore capturing all tracing events
    let diag_store = Arc::new(DiagnosticLogStore::new(128));
    let subscriber =
        tracing_subscriber::registry().with(TracingDiagnosticLayer::with_store(diag_store.clone()));
    let _guard = tracing::subscriber::set_default(subscriber);

    let srv_sock = sock_dir.join("srv.sock");
    let srv_lock = sock_dir.join("srv.lock");
    let srv_endpoint = DaemonEndpoint {
        socket_path: srv_sock.clone(),
        lock_path: srv_lock,
    };

    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let backend = Arc::new(
        RealCoreBackend::with_context(
            linux_profile(),
            paths.clone(),
            BroomieConfig::default(),
            None,
        )
        .expect("real backend"),
    );
    let shutdown = CancellationToken::new();
    let server = DaemonServer::bind_with_options(
        DaemonServerConfig {
            endpoint: srv_endpoint.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        },
        backend,
        None,
        shutdown.clone(),
    )
    .await
    .expect("bind DaemonServer");
    let srv_handle = tokio::spawn(async move { server.serve().await });

    // Rapid connect-and-immediate-drop probes (simulating stale probe / macOS ENOTCONN race)
    for _ in 0..12 {
        if let Ok(s) = std::os::unix::net::UnixStream::connect(&srv_sock) {
            drop(s);
        }
        tokio::task::yield_now().await;
    }

    // Valid daemon client still connects, passes UID verification, and executes a command
    let client = broomie_core::connect_existing(&srv_endpoint, ClientKind::Cli)
        .await
        .expect("connect_existing after probes")
        .expect("expected live daemon client");
    let mut evs = dispatch(&client, CoreCommand::DetectPlatform).await;
    assert!(matches!(evs.pop(), Some(CoreEvent::PlatformDetected(_))));
    drop(client);

    shutdown.cancel();
    srv_handle
        .await
        .expect("serve join")
        .expect("serve clean exit");

    let recorded = diag_store.snapshot();
    let accept_warns: Vec<_> = recorded
        .iter()
        .filter(|e| {
            e.level >= DiagnosticLevel::Warn && e.message.contains("daemon listener accept error")
        })
        .collect();
    assert!(
        accept_warns.is_empty(),
        "expected ZERO daemon listener accept error warnings, got: {accept_warns:?}"
    );
}

#[tokio::test]
async fn v050_diagnostic_log_dedupes_in_memory_entry_against_fmt_detail_line() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home);
    let backend = RealCoreBackend::with_context(
        linux_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("real backend")
    .with_read_only(true);

    let unique_msg = format!(
        "v050-dedupe-warn-{}",
        Utc::now().timestamp_nanos_opt().unwrap_or(42)
    );
    let mem_entry = record_diagnostic(
        DiagnosticLevel::Warn,
        "broomie_core::v050_dedupe_test",
        &unique_msg,
        Some("err=ENOTCONN (os error 57)".to_string()),
    );

    // Persisted tracing_subscriber::fmt line appends the detail fields onto the message line
    // within <= 2 seconds of the in-memory entry timestamp.
    let log_file = paths.broomie_log_file();
    let ts_same = mem_entry.timestamp.to_rfc3339();
    let ts_old = (mem_entry.timestamp - ChronoDuration::seconds(30)).to_rfc3339();
    let other_err = format!(
        "v050-file-only-err-{}",
        Utc::now().timestamp_nanos_opt().unwrap_or(99)
    );
    write_file(
        &log_file,
        format!(
            "{ts_same}  WARN broomie_core::v050_dedupe_test: {unique_msg} err=\"Socket is not connected (os error 57)\"\n\
             {ts_old} ERROR broomie_core::v050_dedupe_file: {other_err}\n"
        )
        .as_bytes(),
    );

    let evs = dispatch(&backend, CoreCommand::ListDiagnosticLogs { limit: 200 }).await;
    let entries = match evs.as_slice() {
        [CoreEvent::DiagnosticLogsReady(list)] => list,
        other => panic!("unexpected events: {other:?}"),
    };

    let matching: Vec<_> = entries
        .iter()
        .filter(|e| {
            e.source == "broomie_core::v050_dedupe_test" && e.message.starts_with(&unique_msg)
        })
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "persisted fmt line with appended detail must dedupe against live entry: {matching:?}"
    );
    assert!(matching[0].id >= 1, "live in-memory entry must win");
    assert_eq!(
        matching[0].detail.as_deref(),
        Some("err=ENOTCONN (os error 57)")
    );
    assert!(
        entries.iter().any(|e| e.message == other_err && e.id == 0),
        "non-matching persisted error entry must still be included"
    );
}

#[tokio::test]
async fn v050_clean_collector_basket_allows_env_example_and_isolates_safety_violations_in_mixed_batch()
 {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let pid = std::process::id();

    // 1. Exact reproduction of Diagnostic Report #2: directory containing `.claude/.../.env.example`
    let skill_dir = home.join(format!(
        "Sync/Organization/BINO/Projects/Applications/bino-ios-{pid}/.claude/skills/mcp-management"
    ));
    let env_example = skill_dir.join("scripts/.env.example");
    write_file(&env_example, b"OPENAI_API_KEY=your-key-here\n");

    let paths = StandardPaths::for_home(home.clone());
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let backend =
        RealCoreBackend::with_context(linux_profile(), paths, cow_vault_test_config(), Some(db))
            .expect("rw backend");

    let dry_evs = dispatch(
        &backend,
        CoreCommand::CleanCollectorBasket {
            items: vec![BasketItem {
                path: skill_dir.clone(),
                size_bytes: 29,
                is_dir: true,
                category: FileVisualCategory::Other,
            }],
            mode: DeletionMode::DryRun,
            allow_nested_project_markers: false,
        },
    )
    .await;
    let dry_sum = dry_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted DryRun");
    assert_eq!(dry_sum.succeeded_count, 1);
    assert_eq!(dry_sum.failed_count, 0);

    let live_evs = dispatch(
        &backend,
        CoreCommand::CleanCollectorBasket {
            items: vec![BasketItem {
                path: skill_dir.clone(),
                size_bytes: 29,
                is_dir: true,
                category: FileVisualCategory::Other,
            }],
            mode: DeletionMode::Permanent,
            allow_nested_project_markers: false,
        },
    )
    .await;
    let live_sum = live_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted Permanent");
    assert_eq!(live_sum.succeeded_count, 1);
    assert_eq!(live_sum.failed_count, 0);
    assert!(!skill_dir.exists());

    // 2. Mixed Collector Basket batch where one item contains a real `.env` secret:
    //    valid items still clean, protected item stays untouched and is recorded as Failed.
    let good_a = home.join(format!("Downloads/basket-good-a-{pid}.bin"));
    let good_b = home.join(format!("Downloads/basket-good-b-{pid}.bin"));
    let bad_dir = home.join(format!("Downloads/basket-secret-{pid}"));
    let real_env = bad_dir.join(".env.production");
    write_file(&good_a, b"good-a");
    write_file(&good_b, b"good-b");
    write_file(&real_env, b"PROD_SECRET=keep-me\n");

    let mixed_evs = dispatch(
        &backend,
        CoreCommand::CleanCollectorBasket {
            items: vec![
                BasketItem {
                    path: good_a.clone(),
                    size_bytes: 6,
                    is_dir: false,
                    category: FileVisualCategory::Other,
                },
                BasketItem {
                    path: bad_dir.clone(),
                    size_bytes: 20,
                    is_dir: true,
                    category: FileVisualCategory::Other,
                },
                BasketItem {
                    path: good_b.clone(),
                    size_bytes: 6,
                    is_dir: false,
                    category: FileVisualCategory::Other,
                },
            ],
            mode: DeletionMode::Permanent,
            allow_nested_project_markers: false,
        },
    )
    .await;
    let mixed_sum = mixed_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted mixed basket");

    assert_eq!(mixed_sum.succeeded_count, 2);
    assert_eq!(mixed_sum.failed_count, 1);
    assert_eq!(mixed_sum.outcomes.len(), 3);
    assert_eq!(mixed_sum.outcomes[0].outcome, "Deleted");
    assert_eq!(mixed_sum.outcomes[1].outcome, "Failed");
    assert!(
        mixed_sum.outcomes[1]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("protected path")),
        "expected protected path failure reason, got {:?}",
        mixed_sum.outcomes[1].error
    );
    assert_eq!(mixed_sum.outcomes[2].outcome, "Deleted");
    assert!(!good_a.exists());
    assert!(!good_b.exists());
    assert!(real_env.exists(), "real .env.production must remain intact");
}

#[tokio::test]
async fn inspect_and_clean_collector_basket_enforces_confirmation_and_hard_floor() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let archive_repo = home.join("Projects/archived-repo");
    let repo_git_head = archive_repo.join(".git/HEAD");
    let repo_env = archive_repo.join("apps/web/.env.production");
    std::fs::create_dir_all(repo_git_head.parent().expect("parent")).expect("mkdir git");
    std::fs::create_dir_all(repo_env.parent().expect("parent")).expect("mkdir env");
    std::fs::write(&repo_git_head, b"ref: refs/heads/main\n").expect("write HEAD");
    std::fs::write(&repo_env, b"API_KEY=secret\n").expect("write env");

    let ssh_folder = home.join("Projects/contains-ssh");
    let ssh_key = ssh_folder.join(".ssh/id_ed25519");
    std::fs::create_dir_all(ssh_key.parent().expect("parent")).expect("mkdir ssh");
    std::fs::write(&ssh_key, b"PRIVATE KEY\n").expect("write ssh");

    let paths = StandardPaths::for_home(home.clone());
    let db = StorageDb::open_in_memory().expect("db");
    let backend =
        RealCoreBackend::with_context(linux_profile(), paths, cow_vault_test_config(), Some(db))
            .expect("backend");

    // 1. InspectCollectorBasketRisks is a read-only background-eligible IPC command.
    let inspect_cmd = CoreCommand::InspectCollectorBasketRisks {
        items: vec![
            BasketItem {
                path: archive_repo.clone(),
                size_bytes: 128,
                is_dir: true,
                category: FileVisualCategory::Other,
            },
            BasketItem {
                path: ssh_folder.clone(),
                size_bytes: 64,
                is_dir: true,
                category: FileVisualCategory::Other,
            },
            BasketItem {
                path: home.clone(),
                size_bytes: 256,
                is_dir: true,
                category: FileVisualCategory::Other,
            },
            BasketItem {
                path: home.parent().expect("tmp parent").to_path_buf(),
                size_bytes: 512,
                is_dir: true,
                category: FileVisualCategory::Other,
            },
        ],
    };
    assert!(is_background_job_allowed(&inspect_cmd));
    assert!(!is_mutating_command(&inspect_cmd));

    let evs = dispatch(&backend, inspect_cmd).await;
    let reports: Vec<broomie_core::BasketItemRiskReport> = evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CollectorBasketRisksReady(r) => Some(r),
            _ => None,
        })
        .expect("CollectorBasketRisksReady");
    assert_eq!(reports.len(), 4);
    assert!(reports[0].hard_blocked_reason.is_none());
    assert_eq!(reports[0].nested_git_count, 1);
    assert_eq!(reports[0].nested_env_count, 1);
    assert!(reports[0].has_nested_project_markers());
    assert!(
        reports[1].hard_blocked_reason.is_some(),
        "nested .ssh must hard-block"
    );
    assert!(
        reports[2].hard_blocked_reason.is_some(),
        "$HOME must hard-block"
    );
    assert!(
        reports[3].hard_blocked_reason.is_some(),
        "ancestor of $HOME must hard-block"
    );

    // 2. Without confirmation (`allow_nested_project_markers: false`), Trash/Permanent refuse archived-repo.
    let err_unconfirmed = backend
        .execute(
            CoreCommand::CleanCollectorBasket {
                items: vec![BasketItem {
                    path: archive_repo.clone(),
                    size_bytes: 128,
                    is_dir: true,
                    category: FileVisualCategory::Other,
                }],
                mode: DeletionMode::Permanent,
                allow_nested_project_markers: false,
            },
            tokio::sync::mpsc::channel(4).0,
            CancellationToken::new(),
        )
        .await
        .expect_err("unconfirmed basket clean must reject nested .git/.env");
    assert!(matches!(
        err_unconfirmed,
        BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
    ));
    assert!(repo_env.exists());
    assert!(repo_git_head.exists());

    // 3. Even WITH `allow_nested_project_markers: true`, the hard floor MUST refuse `.ssh`, `$HOME`,
    //    `$HOME` ancestors, direct `.git`, direct `.env`, and symlinks escaping to an outside `.env`.
    let outside_env = home.join("Projects/live-app/.env");
    std::fs::create_dir_all(outside_env.parent().expect("parent")).expect("mkdir live app");
    std::fs::write(&outside_env, b"LIVE_SECRET=keep\n").expect("write live env");

    #[cfg(unix)]
    let escape_dir = {
        use std::os::unix::fs::symlink;
        let dir = home.join("Projects/escape-basket-dir");
        std::fs::create_dir_all(&dir).expect("mkdir escape dir");
        symlink(&outside_env, dir.join("leak")).expect("symlink outside env");
        dir
    };

    for blocked_path in [
        ssh_folder.clone(),
        home.clone(),
        home.parent().expect("tmp parent").to_path_buf(),
        repo_env.clone(),
        archive_repo.join(".git"),
        #[cfg(unix)]
        escape_dir.clone(),
    ] {
        let res = backend
            .execute(
                CoreCommand::CleanCollectorBasket {
                    items: vec![BasketItem {
                        path: blocked_path.clone(),
                        size_bytes: 64,
                        is_dir: true,
                        category: FileVisualCategory::Other,
                    }],
                    mode: DeletionMode::Permanent,
                    allow_nested_project_markers: true,
                },
                tokio::sync::mpsc::channel(4).0,
                CancellationToken::new(),
            )
            .await;
        assert!(
            matches!(
                res,
                Err(BroomieError::SafetyViolation(
                    SafetyError::ProtectedPath { .. }
                ))
            ),
            "expected ProtectedPath hard-floor error for {blocked_path:?}, got {res:?}"
        );
    }
    assert!(ssh_key.exists());
    assert!(outside_env.exists());

    // 4. With explicit user confirmation (`allow_nested_project_markers: true`), cleaning
    //    `archive_repo` succeeds cleanly in Permanent mode!
    let confirmed_evs = dispatch(
        &backend,
        CoreCommand::CleanCollectorBasket {
            items: vec![BasketItem {
                path: archive_repo.clone(),
                size_bytes: 128,
                is_dir: true,
                category: FileVisualCategory::Other,
            }],
            mode: DeletionMode::Permanent,
            allow_nested_project_markers: true,
        },
    )
    .await;
    let sum = confirmed_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted confirmed basket");
    assert_eq!(sum.succeeded_count, 1);
    assert_eq!(sum.failed_count, 0);
    assert!(!archive_repo.exists());
}
