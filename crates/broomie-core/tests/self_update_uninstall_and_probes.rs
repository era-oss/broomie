#![allow(clippy::expect_used)]

use std::path::PathBuf;

use broomie_core::analyzer::{AppRemnant, RemnantConfidence, RemnantKind};
use broomie_core::platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use broomie_core::recovery::PreMutationSnapshotProvider;
use broomie_core::storage::StorageDb;
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    MockCoreBackend, RealCoreBackend, host_dist_target_triple, is_newer_version,
    parse_github_release_json, parse_semver_triple, parse_sha256_checksum, sha256_hex,
    verify_sha256_bytes,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn linux_x86_64_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

fn cow_vault_test_config() -> BroomieConfig {
    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cfg
}

async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    backend
        .execute(cmd, tx, cancel)
        .await
        .expect("backend command should succeed");
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

#[test]
fn sha256_nist_vectors_and_verify() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // Multi-block payload (>64 bytes) to exercise block boundary + padding.
    let repeated = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    assert_eq!(
        sha256_hex(repeated),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );

    assert!(verify_sha256_bytes(
        b"",
        "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    ));
    assert!(verify_sha256_bytes(
        b"abc",
        "  ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  "
    ));
    assert!(!verify_sha256_bytes(
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae"
    ));
    assert!(!verify_sha256_bytes(b"abc", "short"));
    assert!(!verify_sha256_bytes(
        b"abc",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
    ));
}

#[test]
fn semver_parsing_comparison_and_target_triples() {
    assert_eq!(parse_semver_triple("v0.1.0"), Some((0, 1, 0)));
    assert_eq!(parse_semver_triple("1.12.3-beta.2+exp"), Some((1, 12, 3)));
    assert_eq!(parse_semver_triple("1.2"), None);

    assert!(is_newer_version("0.1.0", "v0.1.1"));
    assert!(is_newer_version("0.9.9", "1.0.0"));
    assert!(is_newer_version("0.2.0-rc.1", "0.2.0"));
    assert!(is_newer_version("0.2.0-alpha.2", "0.2.0-beta.1"));
    assert!(!is_newer_version("0.2.0", "0.2.0"));
    assert!(!is_newer_version("0.2.0", "0.1.9"));
    assert!(!is_newer_version("0.2.0", "0.2.0-rc.1"));

    let mut p = linux_x86_64_profile();
    assert_eq!(
        host_dist_target_triple(&p),
        Some("x86_64-unknown-linux-gnu")
    );
    p.arch = "amd64".to_string();
    assert_eq!(
        host_dist_target_triple(&p),
        Some("x86_64-unknown-linux-gnu")
    );
    p.arch = "aarch64".to_string();
    assert_eq!(
        host_dist_target_triple(&p),
        Some("aarch64-unknown-linux-gnu")
    );
    p.os = OsKind::MacOs {
        version: "15.0".to_string(),
    };
    assert_eq!(host_dist_target_triple(&p), Some("aarch64-apple-darwin"));
    p.arch = "x86_64".to_string();
    assert_eq!(host_dist_target_triple(&p), Some("x86_64-apple-darwin"));
    p.os = OsKind::Windows {
        build: "26100".to_string(),
    };
    assert_eq!(host_dist_target_triple(&p), Some("x86_64-pc-windows-msvc"));
    p.arch = "aarch64".to_string();
    assert_eq!(host_dist_target_triple(&p), Some("aarch64-pc-windows-msvc"));
    p.arch = "riscv64".to_string();
    assert_eq!(host_dist_target_triple(&p), None);
}

#[test]
fn parse_github_release_json_and_checksums() {
    let payload = r####"{
        "tag_name": "v0.4.2",
        "html_url": "https://github.com/era-oss/broomie/releases/tag/v0.4.2",
        "body": "### Release Notes\nFixed everything.",
        "assets": [
            {
                "name": "broomie-installer.sh",
                "browser_download_url": "https://downloads.example/broomie-installer.sh"
            },
            {
                "name": "broomie-aarch64-apple-darwin.tar.xz",
                "browser_download_url": "https://downloads.example/broomie-aarch64-apple-darwin.tar.xz"
            },
            {
                "name": "broomie-aarch64-apple-darwin.tar.xz.sha256",
                "browser_download_url": "https://downloads.example/broomie-aarch64-apple-darwin.tar.xz.sha256"
            },
            {
                "name": "sha256sum.txt",
                "browser_download_url": "https://downloads.example/sha256sum.txt"
            }
        ]
    }"####;

    let mac = parse_github_release_json(payload, "0.4.0", "aarch64-apple-darwin")
        .expect("parse mac release");
    assert_eq!(mac.current_version, "0.4.0");
    assert_eq!(mac.latest_version, "0.4.2");
    assert!(mac.update_available);
    assert_eq!(
        mac.asset_name.as_deref(),
        Some("broomie-aarch64-apple-darwin.tar.xz")
    );
    assert_eq!(
        mac.asset_url.as_deref(),
        Some("https://downloads.example/broomie-aarch64-apple-darwin.tar.xz")
    );
    assert_eq!(
        mac.sha256_url.as_deref(),
        Some("https://downloads.example/broomie-aarch64-apple-darwin.tar.xz.sha256")
    );
    assert!(
        mac.notes_excerpt
            .as_deref()
            .is_some_and(|s| s.contains("Fixed everything."))
    );

    let same_ver = parse_github_release_json(payload, "0.4.2", "x86_64-unknown-linux-gnu")
        .expect("parse up-to-date release");
    assert!(!same_ver.update_available);
    assert!(same_ver.asset_name.is_none());
    assert_eq!(
        same_ver.sha256_url.as_deref(),
        Some("https://downloads.example/sha256sum.txt")
    );

    assert!(parse_github_release_json("{}", "0.1.0", "x86_64-unknown-linux-gnu").is_err());
    assert!(parse_github_release_json("not-json", "0.1.0", "x86_64-unknown-linux-gnu").is_err());

    let checksums = "\
# Release checksums
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  broomie-x86_64-unknown-linux-gnu.tar.xz
BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD *broomie-aarch64-apple-darwin.tar.xz
";
    assert_eq!(
        parse_sha256_checksum(checksums, "broomie-aarch64-apple-darwin.tar.xz").as_deref(),
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(parse_sha256_checksum(checksums, "unknown.zip"), None);
}

#[tokio::test]
async fn mock_core_backend_emits_orphan_outdated_hw_net_events_and_respects_keep_data() {
    let mock = MockCoreBackend::new();

    let orphan_evs = dispatch(&mock, CoreCommand::ScanOrphanedAppData).await;
    match orphan_evs.as_slice() {
        [CoreEvent::OrphanedAppDataReady(entries)] => {
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].confidence, RemnantConfidence::High);
            assert!(entries[0].selected_by_default);
            assert_eq!(entries[1].confidence, RemnantConfidence::Medium);
            assert!(!entries[1].selected_by_default);
        }
        other => panic!("unexpected orphan events: {other:?}"),
    }

    let outdated_evs = dispatch(&mock, CoreCommand::ScanOutdatedPackages).await;
    match outdated_evs.as_slice() {
        [CoreEvent::OutdatedPackagesReady(report)] => {
            assert_eq!(report.packages.len(), 2);
            assert!(report.packages.iter().any(|p| p.manager == "brew"));
            assert!(report.packages.iter().any(|p| p.manager == "pacman"));
        }
        other => panic!("unexpected outdated events: {other:?}"),
    }

    let hw_evs = dispatch(&mock, CoreCommand::SampleHardwareHealth).await;
    match hw_evs.as_slice() {
        [CoreEvent::HardwareHealthReady(snap)] => {
            let battery = snap.battery.as_ref().expect("mock battery");
            assert!(battery.present);
            assert!(battery.max_capacity_percent.is_some_and(|p| p >= 80.0));
            assert_eq!(snap.smart_disks.len(), 1);
            assert_eq!(snap.smart_disks[0].healthy, Some(true));
        }
        other => panic!("unexpected hardware events: {other:?}"),
    }

    let net_evs = dispatch(&mock, CoreCommand::SampleProcessNetwork { top: 2 }).await;
    match net_evs.as_slice() {
        [CoreEvent::ProcessNetworkReady(procs)] => {
            assert_eq!(procs.len(), 2);
        }
        other => panic!("unexpected network events: {other:?}"),
    }

    let net_top1 = dispatch(&mock, CoreCommand::SampleProcessNetwork { top: 1 }).await;
    match net_top1.as_slice() {
        [CoreEvent::ProcessNetworkReady(procs)] => assert_eq!(procs.len(), 1),
        other => panic!("unexpected network top=1 events: {other:?}"),
    }

    // Verify keep_data filters personal user data remnants in MockCoreBackend too.
    let home = mock.paths().home;
    let mock_with_data = MockCoreBackend::new().with_remnants(vec![
        AppRemnant {
            app_name: "GhostBrowser".to_string(),
            path: home.join(".local/share/GhostBrowser/User Data"),
            size_bytes: 50_000,
            kind: RemnantKind::Data,
        },
        AppRemnant {
            app_name: "GhostBrowser".to_string(),
            path: home.join(".cache/GhostBrowser"),
            size_bytes: 12_000,
            kind: RemnantKind::Cache,
        },
    ]);
    let keep_evs = dispatch(
        &mock_with_data,
        CoreCommand::UninstallApp {
            app_identifier: "GhostBrowser".to_string(),
            remnants_only: true,
            mode: DeletionMode::DryRun,
            keep_data: true,
            selected_remnant_paths: None,
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    let clean = keep_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted emitted");
    assert_eq!(clean.succeeded_count, 1);
    assert_eq!(clean.outcomes[0].path, home.join(".cache/GhostBrowser"));
}

#[tokio::test]
async fn real_core_backend_handles_orphan_outdated_hw_net_read_only_and_keep_data() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let orphan_bundle = home.join(".local/share/com.example.retired-suite");
    let orphan_cfg = home.join(".config/phantom-notes");
    let allowlisted_git = home.join(".config/git");
    std::fs::create_dir_all(&orphan_bundle).expect("mkdir bundle");
    std::fs::create_dir_all(&orphan_cfg).expect("mkdir cfg");
    std::fs::create_dir_all(&allowlisted_git).expect("mkdir git");
    std::fs::write(orphan_bundle.join("data.bin"), vec![0u8; 64]).expect("write bundle");
    std::fs::write(orphan_cfg.join("prefs.toml"), b"theme='dark'").expect("write cfg");
    std::fs::write(allowlisted_git.join("config"), b"[user]\n").expect("write git");

    // GhostApp remnants: one personal data dir (~/.local/share/GhostApp) and one cache dir (~/.cache/GhostApp).
    let ghost_data = home.join(".local/share/GhostApp");
    let ghost_cache = home.join(".cache/GhostApp");
    std::fs::create_dir_all(ghost_data.join("Profiles")).expect("mkdir ghost data");
    std::fs::create_dir_all(&ghost_cache).expect("mkdir ghost cache");
    std::fs::write(ghost_data.join("Profiles/user.db"), b"sqlite").expect("write user.db");
    std::fs::write(ghost_cache.join("cache.bin"), vec![1u8; 128]).expect("write cache.bin");

    let paths = StandardPaths::for_home(home.clone());
    let profile = linux_x86_64_profile();

    // First verify read-only mode allows all 4 read-only orphan, outdated, hardware, and network commands.
    let ro_backend = RealCoreBackend::with_context(
        profile.clone(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("ro backend")
    .with_read_only(true);

    let orphan_evs = dispatch(&ro_backend, CoreCommand::ScanOrphanedAppData).await;
    match orphan_evs.as_slice() {
        [CoreEvent::OrphanedAppDataReady(entries)] => {
            assert!(
                entries
                    .iter()
                    .any(|e| e.path == orphan_bundle && e.confidence == RemnantConfidence::High),
                "expected reverse-DNS orphan entry, got {entries:?}"
            );
            assert!(
                entries
                    .iter()
                    .any(|e| e.path == orphan_cfg && e.confidence == RemnantConfidence::Medium),
                "expected standalone orphan entry, got {entries:?}"
            );
            assert!(
                !entries.iter().any(|e| e.path == allowlisted_git),
                "allowlisted git dir must not be flagged as orphan"
            );
        }
        other => panic!("unexpected orphan events: {other:?}"),
    }

    let outdated_evs = dispatch(&ro_backend, CoreCommand::ScanOutdatedPackages).await;
    assert!(matches!(
        outdated_evs.as_slice(),
        [CoreEvent::OutdatedPackagesReady(_)]
    ));

    let hw_evs = dispatch(&ro_backend, CoreCommand::SampleHardwareHealth).await;
    assert!(
        hw_evs.iter().all(|e| matches!(
            e,
            CoreEvent::HardwareHealthReady(_) | CoreEvent::SmartFailureTransitionAlert { .. }
        )),
        "unexpected hardware health events: {hw_evs:?}"
    );
    assert_eq!(
        hw_evs
            .iter()
            .filter(|e| matches!(e, CoreEvent::HardwareHealthReady(_)))
            .count(),
        1,
        "expected exactly one HardwareHealthReady event: {hw_evs:?}"
    );

    let net_evs = dispatch(&ro_backend, CoreCommand::SampleProcessNetwork { top: 5 }).await;
    match net_evs.as_slice() {
        [CoreEvent::ProcessNetworkReady(procs)] => assert!(procs.len() <= 5),
        other => panic!("unexpected process network events: {other:?}"),
    }

    // Verify cancellation is respected cleanly.
    let (tx, _rx) = mpsc::channel(8);
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let err = ro_backend
        .execute(CoreCommand::ScanOrphanedAppData, tx, cancelled)
        .await
        .expect_err("cancelled scan should return Cancelled");
    assert!(matches!(err, BroomieError::Cancelled));

    // Verify UninstallApp { keep_data: true } in RealCoreBackend deletes cache but preserves personal data.
    let storage = StorageDb::open(&paths.broomie_telemetry_db()).expect("open telemetry db");
    let rw_backend =
        RealCoreBackend::with_context(profile, paths, cow_vault_test_config(), Some(storage))
            .expect("rw backend");

    let uninst_evs = dispatch(
        &rw_backend,
        CoreCommand::UninstallApp {
            app_identifier: "GhostApp".to_string(),
            remnants_only: true,
            mode: DeletionMode::Permanent,
            keep_data: true,
            selected_remnant_paths: None,
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    let summary = uninst_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted emitted");
    assert_eq!(summary.succeeded_count, 1);
    assert_eq!(summary.outcomes[0].path, PathBuf::from(&ghost_cache));
    assert!(!ghost_cache.exists(), "cache remnant should be deleted");
    assert!(
        ghost_data.join("Profiles/user.db").exists(),
        "personal user data should be preserved under keep_data=true"
    );

    // Verify serde default for keep_data and selected_remnant_paths when omitted in JSON.
    let parsed: CoreCommand = serde_json::from_str(
        r#"{"UninstallApp":{"app_identifier":"Foo","remnants_only":true,"mode":"DryRun"}}"#,
    )
    .expect("deserialize UninstallApp without keep_data");
    match parsed {
        CoreCommand::UninstallApp {
            keep_data,
            selected_remnant_paths,
            ..
        } => {
            assert!(!keep_data);
            assert!(selected_remnant_paths.is_none());
        }
        other => panic!("unexpected parsed command: {other:?}"),
    }
}

#[tokio::test]
async fn scan_app_leftovers_and_selective_uninstall_deletes_only_checked_paths() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let desktop_dir = home.join(".local/share/applications");
    std::fs::create_dir_all(&desktop_dir).expect("mkdir desktop");
    let desktop_file = desktop_dir.join("GhostNote.desktop");
    std::fs::write(
        &desktop_file,
        "[Desktop Entry]\nType=Application\nName=GhostNote\nExec=ghostnote\n",
    )
    .expect("write desktop");

    let cfg_dir = home.join(".config/GhostNote");
    let cache_dir = home.join(".cache/GhostNote");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
    std::fs::write(cfg_dir.join("settings.json"), b"{}").expect("write cfg");
    std::fs::write(cache_dir.join("cache.bin"), b"abc").expect("write cache");

    let paths = StandardPaths::for_home(home.clone());
    let profile = linux_x86_64_profile();
    let backend = RealCoreBackend::with_context(profile, paths, cow_vault_test_config(), None)
        .expect("backend");

    let scan_evs = dispatch(
        &backend,
        CoreCommand::ScanAppLeftovers {
            app_identifier: "GhostNote".to_string(),
        },
    )
    .await;
    let remnants = match scan_evs.as_slice() {
        [
            CoreEvent::AppLeftoversReady {
                app_identifier,
                remnants,
            },
        ] => {
            assert_eq!(app_identifier, "GhostNote");
            remnants.clone()
        }
        other => panic!("unexpected ScanAppLeftovers events: {other:?}"),
    };
    assert!(remnants.iter().any(|r| r.path == cfg_dir));
    assert!(remnants.iter().any(|r| r.path == cache_dir));
    assert!(
        !remnants.iter().any(|r| r.path == desktop_file),
        "install_path must be excluded from leftovers"
    );

    // Confirm uninstall with ONLY cache_dir checked; cfg_dir must remain untouched.
    let uninst_evs = dispatch(
        &backend,
        CoreCommand::UninstallApp {
            app_identifier: "GhostNote".to_string(),
            remnants_only: false,
            mode: DeletionMode::Permanent,
            keep_data: false,
            selected_remnant_paths: Some(vec![cache_dir.clone()]),
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    let clean = uninst_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted emitted");
    assert_eq!(clean.succeeded_count, 2);
    assert!(!cache_dir.exists(), "checked leftover must be removed");
    assert!(!desktop_file.exists(), "app entry must be removed");
    assert!(cfg_dir.exists(), "unchecked leftover must remain untouched");
}
