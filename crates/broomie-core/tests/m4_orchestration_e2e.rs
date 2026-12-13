//! End-to-end orchestration tests for Milestone M4 (`broomie-core` Wave 4B):
//! 1. Rule v2 `SqliteVacuum` and `Truncate` safe execution via `SafetyGuard::execute_clean`.
//! 2. Policy-as-Code (`policy.toml` + sandboxed `.broomie.toml`) via `ValidatePolicyCode` / `DiffPolicyCode`.
//! 3. Deterministic CI runner reclaim (`RunCiClean`) & `packaging/github-action/action.yml`.
//! 4. Track C & D `CoreCommand`s (`ForecastDiskExhaustion`, `InspectStoragePools`, `InspectNixGcRoots`,
//!    `RunFleetStatus`, `RunFleetProposals`, `ImportFleetTargets`, `SyncCommunityRulePack`).
//! 5. Daemon-hosted authenticated Prometheus (`/metrics` + Bearer token + `/healthz`),
//!    `TriggerMetric::DiskDaysRemaining`, and opt-in-only OTLP defaults.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(feature = "test-support")]
use broomie_core::MockCoreBackend;
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, CommunityRulePackManifest, RiskLevel, load_rules,
};
use broomie_core::config::{BroomieConfig, DeletionMode, PrometheusDaemonConfig};
use broomie_core::daemon::{DaemonServer, DaemonServerConfig};
use broomie_core::engine::RealCoreBackend;
use broomie_core::events::FleetImportSource;
use broomie_core::monitor::{ResourceMonitor, TriggerMetric};
use broomie_core::platform::crypto_sign::Ed25519Keypair;
use broomie_core::platform::{MockProcessBackend, PrivilegeLevel, StandardPaths, sha256_hex};
use broomie_core::safety::SafetyGuard;
use broomie_core::storage::{DirSnapshot, DiskSnapshotRecord, StorageDb, TriggerRuleRecord};
use broomie_core::{AccessClass, CiCleanRequest, CoreBackend, CoreCommand, CoreEvent};
use chrono::Utc;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn exec_all<B: CoreBackend>(
    backend: &B,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, broomie_core::BroomieError> {
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    res.map(|()| events)
}

#[test]
fn rule_v2_truncate_and_sqlite_vacuum_execute_safely_and_reject_symlinks() {
    let tmp = tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let cache_dir = tmp.path().join(".cache/m4_exec");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. Truncate item (RuleCleanMethod::Truncate emits FileDelete + Truncate note metadata)
    let log_file = cache_dir.join("service.log");
    fs::write(&log_file, vec![b'A'; 8192]).unwrap();

    // 2. SqliteVacuum item with bloat
    let db_file = cache_dir.join("history.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_file).unwrap();
        conn.execute_batch(
            "CREATE TABLE bloat (payload TEXT);
             WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 500)
             INSERT INTO bloat SELECT printf('%0200d', x) FROM cnt;
             DELETE FROM bloat;",
        )
        .unwrap();
    }
    let before_db_len = fs::metadata(&db_file).unwrap().len();

    // 3. Symlink escape target must be rejected
    #[cfg(unix)]
    let symlink_target = {
        let outside = tmp.path().join("outside.log");
        fs::write(&outside, b"keep-me").unwrap();
        let link = cache_dir.join("escape.log");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        link
    };

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    let trunc_item = CleanItem {
        id: "rule.trunc".to_string(),
        cleaner_id: "rule.test".to_string(),
        label: "Truncate Log".to_string(),
        path: log_file.clone(),
        allowed_root: Some(cache_dir.clone()),
        size_bytes: 8192,
        file_count: 1,
        category: CleanerCategory::App,
        risk: RiskLevel::Moderate,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some("Method: Truncate (safe zero-byte file truncation metadata)".to_string()),
    };
    let vac_item = CleanItem {
        id: "rule.vac".to_string(),
        cleaner_id: "rule.test".to_string(),
        label: "Vacuum DB".to_string(),
        path: db_file.clone(),
        allowed_root: Some(cache_dir.clone()),
        size_bytes: before_db_len,
        file_count: 1,
        category: CleanerCategory::App,
        risk: RiskLevel::Safe,
        method: CleanMethod::SqliteVacuum,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some("Method: SqliteVacuum (in-place SQLite VACUUM)".to_string()),
    };

    let summary = guard
        .execute_clean(
            &[trunc_item, vac_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &cancel,
        )
        .expect("execute_clean");
    assert_eq!(summary.succeeded_count, 2);
    assert_eq!(summary.failed_count, 0);
    // File must still exist with 0 bytes (truncated in place, not unlinked)
    assert!(log_file.exists());
    assert_eq!(fs::metadata(&log_file).unwrap().len(), 0);
    assert!(fs::metadata(&db_file).unwrap().len() <= before_db_len);

    #[cfg(unix)]
    {
        let bad_trunc = CleanItem {
            id: "rule.trunc.symlink".to_string(),
            cleaner_id: "rule.test".to_string(),
            label: "Bad Symlink".to_string(),
            path: symlink_target,
            allowed_root: Some(cache_dir),
            size_bytes: 7,
            file_count: 1,
            category: CleanerCategory::App,
            risk: RiskLevel::Moderate,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some("Method: Truncate".to_string()),
        };
        let res = guard.execute_clean(
            &[bad_trunc],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &cancel,
        );
        assert!(res.is_err(), "symlink truncate target must be rejected");
    }
}

#[tokio::test]
async fn m4_commands_policy_classification_and_e2e_execution() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().to_path_buf();
    let paths = StandardPaths::for_home(home.clone());
    fs::create_dir_all(&paths.config_dir).unwrap();
    fs::create_dir_all(&paths.data_dir).unwrap();

    // Seed telemetry.db with synthetic disk_snapshots + Junk Radar growth + DiskDaysRemaining trigger
    let now = Utc::now();
    let now_ms = now.timestamp_millis();
    let day_ms = 86_400_000_i64;
    let gib = 1024_u64 * 1024 * 1024;
    {
        let db = StorageDb::open(&paths.broomie_telemetry_db()).unwrap();
        // Rapidly growing /mnt/synthetic volume: +40 GiB/day, nearing capacity (say 80 GiB, 120 GiB, 160 GiB, 200 GiB)
        for (idx, days_ago) in [3_i64, 2, 1, 0].iter().enumerate() {
            let used = (80 + idx as u64 * 40) * gib;
            db.insert_disk_snapshot(&DiskSnapshotRecord {
                id: format!("snap-{idx}"),
                root_path: "/".to_string(),
                label: Some(format!("day-{idx}")),
                captured_at_ms: now_ms - days_ago * day_ms,
                total_bytes: used,
                file_count: 1000,
                dir_count: 100,
                payload_json: "{}".to_string(),
            })
            .unwrap();
        }
        db.record_dir_snapshots(
            "s1",
            now - chrono::Duration::days(2),
            &[DirSnapshot {
                dir_path: "/var/log".to_string(),
                category: "Logs".to_string(),
                size_bytes: 5 * gib,
                file_count: 50,
            }],
        )
        .unwrap();
        db.record_dir_snapshots(
            "s2",
            now,
            &[DirSnapshot {
                dir_path: "/var/log".to_string(),
                category: "Logs".to_string(),
                size_bytes: 25 * gib,
                file_count: 250,
            }],
        )
        .unwrap();
        db.upsert_trigger_rule(&TriggerRuleRecord {
            id: "trig-eta".to_string(),
            name: "Low Disk Runway".to_string(),
            enabled: true,
            metric: TriggerMetric::DiskDaysRemaining.as_str().to_string(),
            comparator: "lt".to_string(),
            threshold_value: 30.0,
            sustained_secs: 0,
            action_kind: "os_notification".to_string(),
            action_target: None,
            cooldown_secs: 60,
            last_triggered_ms: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        })
        .unwrap();
    }

    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("backend");

    // Verify command policies
    assert_eq!(
        CoreCommand::ForecastDiskExhaustion {
            mount: None,
            lookback_days: None
        }
        .command_policy()
        .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::InspectStoragePools
            .command_policy()
            .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::InspectNixGcRoots.command_policy().access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::RunFleetStatus {
            inventory_path: None,
            tag: None
        }
        .command_policy()
        .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::RunFleetProposals {
            inventory_path: None,
            tag: None
        }
        .command_policy()
        .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::ImportFleetTargets {
            source: FleetImportSource::SshConfig { path: None },
            inventory_path: None
        }
        .command_policy()
        .access_class,
        AccessClass::Mutating
    );
    assert_eq!(
        CoreCommand::SyncCommunityRulePack {
            source: "x".into(),
            pinned_pubkey_hex: None,
            dry_run: true
        }
        .command_policy()
        .access_class,
        AccessClass::Mutating
    );
    assert_eq!(
        CoreCommand::ValidatePolicyCode {
            path: PathBuf::from("policy.toml"),
            repo_root: None
        }
        .command_policy()
        .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::DiffPolicyCode {
            path: PathBuf::from("policy.toml"),
            repo_root: None
        }
        .command_policy()
        .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::RunCiClean(CiCleanRequest::default())
            .command_policy()
            .access_class,
        AccessClass::Mutating
    );

    // 1. ForecastDiskExhaustion
    let evs = exec_all(
        &backend,
        CoreCommand::ForecastDiskExhaustion {
            mount: Some("/".to_string()),
            lookback_days: Some(30),
        },
    )
    .await
    .expect("ForecastDiskExhaustion");
    match evs.as_slice() {
        [CoreEvent::DiskForecastReady(rep)] => {
            assert!(!rep.volumes.is_empty());
            let vol = &rep.volumes[0];
            assert!(vol.daily_growth_bytes > 0.0);
            assert!(vol.days_remaining.is_some());
        }
        other => panic!("unexpected forecast events: {other:?}"),
    }

    // Verify TriggerMetric::DiskDaysRemaining fires using the cached forecast
    let snap = ResourceMonitor::new().unwrap().sample();
    let fired = backend
        .run_v13_trigger_tick(&snap, None)
        .await
        .expect("trigger tick");
    assert!(
        fired
            .iter()
            .any(|a| a.metric == TriggerMetric::DiskDaysRemaining),
        "expected DiskDaysRemaining trigger to fire on rapid growth fixture; fired={fired:?}"
    );

    // 2. InspectStoragePools + InspectNixGcRoots
    let pool_evs = exec_all(&backend, CoreCommand::InspectStoragePools)
        .await
        .expect("InspectStoragePools");
    assert!(matches!(
        pool_evs.as_slice(),
        [CoreEvent::StoragePoolsInspected(_)]
    ));

    let nix_evs = exec_all(&backend, CoreCommand::InspectNixGcRoots)
        .await
        .expect("InspectNixGcRoots");
    assert!(matches!(
        nix_evs.as_slice(),
        [CoreEvent::NixGcRootsInspected(_)]
    ));

    // 3. ImportFleetTargets from ssh_config + tailscale json
    let ssh_cfg = home.join("ssh_config");
    fs::write(
        &ssh_cfg,
        "Host nas1\n  HostName 10.0.0.10\n  User admin\n  Port 22\n",
    )
    .unwrap();
    let inv_path = paths.config_dir.join("fleet.toml");
    let imp_evs = exec_all(
        &backend,
        CoreCommand::ImportFleetTargets {
            source: FleetImportSource::SshConfig {
                path: Some(ssh_cfg),
            },
            inventory_path: Some(inv_path.clone()),
        },
    )
    .await
    .expect("ImportFleetTargets");
    match imp_evs.as_slice() {
        [CoreEvent::FleetTargetsImported(rep)] => {
            assert_eq!(rep.imported_count, 1);
            assert_eq!(rep.total_hosts, 1);
            assert!(inv_path.is_file());
        }
        other => panic!("unexpected fleet import events: {other:?}"),
    }

    // 4. SyncCommunityRulePack (fail-closed on bad signature + success on valid Ed25519 pack)
    let pack_dir = home.join("community_pack");
    fs::create_dir_all(&pack_dir).unwrap();
    let pack_toml = br#"
[[rules]]
id = "community.m4_sample"
name = "M4 Sample Cache"
description = "Sample community rule"
category = "App"
risk = "Safe"

[[rules.targets]]
label = "Sample Cache"
paths = ["~/.cache/m4-community-sample"]
"#;
    let keypair = Ed25519Keypair::from_seed_bytes([0x55; 32]);
    let pk_hex = keypair.public_key().to_hex();
    let sig_hex = keypair.sign(pack_toml).to_hex();
    let manifest = CommunityRulePackManifest {
        id: "m4.sample.pack".to_string(),
        name: "M4 Sample Pack".to_string(),
        version: "1.0.0".to_string(),
        author: "test".to_string(),
        license: "GPL-3.0-only".to_string(),
        rules_count: 1,
        sha256: sha256_hex(pack_toml),
    };
    fs::write(
        pack_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(pack_dir.join("pack.toml"), pack_toml).unwrap();
    fs::write(pack_dir.join("pack.sig"), "00".repeat(64)).unwrap();

    // Bad signature rejected fail-closed
    let err = exec_all(
        &backend,
        CoreCommand::SyncCommunityRulePack {
            source: pack_dir.to_string_lossy().into_owned(),
            pinned_pubkey_hex: Some(pk_hex.clone()),
            dry_run: false,
        },
    )
    .await
    .expect_err("bad signature must fail closed");
    assert!(err.to_string().contains("signature"));

    // Valid signature verifies, caps at Caution, installs under user rules dir, and load_rules picks it up
    fs::write(pack_dir.join("pack.sig"), sig_hex).unwrap();
    let sync_evs = exec_all(
        &backend,
        CoreCommand::SyncCommunityRulePack {
            source: pack_dir.to_string_lossy().into_owned(),
            pinned_pubkey_hex: Some(pk_hex),
            dry_run: false,
        },
    )
    .await
    .expect("SyncCommunityRulePack valid");
    match sync_evs.as_slice() {
        [CoreEvent::CommunityRulePackSynced(rep)] => {
            assert_eq!(rep.rules_installed, 1);
            assert!(rep.installed_path.as_ref().unwrap().is_dir());
        }
        other => panic!("unexpected sync events: {other:?}"),
    }
    let loaded_rules = load_rules(&paths).expect("load_rules");
    let installed_rule = loaded_rules
        .iter()
        .find(|r| r.id == "community.m4_sample")
        .expect("installed community rule loaded");
    assert_eq!(installed_rule.risk, RiskLevel::Caution);

    // 5. ValidatePolicyCode & DiffPolicyCode
    let policy_path = home.join("policy.toml");
    fs::write(
        &policy_path,
        "version = 1\nrisk_ceiling = \"Moderate\"\nmin_age_days = 21\n",
    )
    .unwrap();
    let val_evs = exec_all(
        &backend,
        CoreCommand::ValidatePolicyCode {
            path: policy_path.clone(),
            repo_root: None,
        },
    )
    .await
    .expect("ValidatePolicyCode");
    assert!(matches!(
        val_evs.as_slice(),
        [CoreEvent::PolicyCodeValidated(rep)] if rep.valid
    ));

    let diff_evs = exec_all(
        &backend,
        CoreCommand::DiffPolicyCode {
            path: policy_path,
            repo_root: None,
        },
    )
    .await
    .expect("DiffPolicyCode");
    assert!(matches!(
        diff_evs.as_slice(),
        [CoreEvent::PolicyCodeDiffed(rep)] if rep.has_changes
    ));

    // 6. RunCiClean dry-run + GitHub step summary
    let ci_evs = exec_all(
        &backend,
        CoreCommand::RunCiClean(CiCleanRequest {
            target_free_gb: 0.0,
            dry_run: true,
            github_summary: true,
            categories: vec!["DevGlobal".to_string()],
            max_risk: RiskLevel::Safe,
            target_mount: Some(home.clone()),
        }),
    )
    .await
    .expect("RunCiClean");
    match ci_evs.as_slice() {
        [CoreEvent::CiCleanCompleted(rep)] => {
            assert!(rep.target_met);
            assert!(
                rep.github_step_summary
                    .as_deref()
                    .unwrap()
                    .contains("Broomie CI Runner Reclaim Summary")
            );
        }
        other => panic!("unexpected ci_clean events: {other:?}"),
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn mock_backend_supports_all_m4_commands_and_enforces_read_only() {
    let mock = MockCoreBackend::new();
    let tmp = tempdir().unwrap();
    let policy_path = tmp.path().join("policy.toml");
    fs::write(&policy_path, "version = 1\nrisk_ceiling = \"Safe\"\n").unwrap();

    assert!(matches!(
        exec_all(
            &mock,
            CoreCommand::ForecastDiskExhaustion {
                mount: None,
                lookback_days: None
            }
        )
        .await
        .unwrap()
        .as_slice(),
        [CoreEvent::DiskForecastReady(_)]
    ));
    assert!(matches!(
        exec_all(&mock, CoreCommand::InspectStoragePools)
            .await
            .unwrap()
            .as_slice(),
        [CoreEvent::StoragePoolsInspected(_)]
    ));
    assert!(matches!(
        exec_all(&mock, CoreCommand::InspectNixGcRoots)
            .await
            .unwrap()
            .as_slice(),
        [CoreEvent::NixGcRootsInspected(_)]
    ));
    assert!(matches!(
        exec_all(
            &mock,
            CoreCommand::RunFleetStatus {
                inventory_path: None,
                tag: None
            }
        )
        .await
        .unwrap()
        .as_slice(),
        [CoreEvent::FleetStatusReady(_)]
    ));
    assert!(matches!(
        exec_all(
            &mock,
            CoreCommand::RunFleetProposals {
                inventory_path: None,
                tag: None
            }
        )
        .await
        .unwrap()
        .as_slice(),
        [CoreEvent::FleetProposalsReady(_)]
    ));
    assert!(matches!(
        exec_all(
            &mock,
            CoreCommand::ValidatePolicyCode {
                path: policy_path.clone(),
                repo_root: None
            }
        )
        .await
        .unwrap()
        .as_slice(),
        [CoreEvent::PolicyCodeValidated(_)]
    ));
    assert!(matches!(
        exec_all(
            &mock,
            CoreCommand::DiffPolicyCode {
                path: policy_path,
                repo_root: None
            }
        )
        .await
        .unwrap()
        .as_slice(),
        [CoreEvent::PolicyCodeDiffed(_)]
    ));

    let ro = MockCoreBackend::new().with_read_only(true);
    assert!(
        exec_all(
            &ro,
            CoreCommand::ImportFleetTargets {
                source: FleetImportSource::SshConfig { path: None },
                inventory_path: None
            }
        )
        .await
        .is_err()
    );
    assert!(
        exec_all(
            &ro,
            CoreCommand::SyncCommunityRulePack {
                source: "pack".into(),
                pinned_pubkey_hex: None,
                dry_run: true
            }
        )
        .await
        .is_err()
    );
}

#[test]
fn config_defaults_disable_prometheus_and_otlp_and_never_serialize_secrets() {
    let cfg = BroomieConfig::default();
    assert!(!cfg.prometheus.enabled);
    assert_eq!(cfg.prometheus.bind, "127.0.0.1:9464");
    assert!(!cfg.otlp.enabled);
    let toml_text = toml::to_string(&cfg).expect("serialize default config");
    assert!(!toml_text.contains("bearer_token ="));
    assert!(!toml_text.contains("auth_token ="));
}

#[tokio::test]
async fn daemon_hosted_prometheus_enforces_bearer_auth_and_serves_metrics() {
    #[cfg(unix)]
    let tmp = tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(windows)]
    let tmp = tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    fs::create_dir_all(&paths.config_dir).unwrap();
    fs::create_dir_all(&paths.data_dir).unwrap();
    fs::create_dir_all(&paths.state_dir).unwrap();

    // Pick a free ephemeral port on 127.0.0.1
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let prom_addr = probe.local_addr().unwrap();
    drop(probe);

    let env_name = "BROOMIE_TEST_M4_PROM_TOKEN";
    // SAFETY: test-local unique env var for PrometheusDaemonConfig bearer_token_env lookup.
    unsafe {
        std::env::set_var(env_name, "m4-super-secret-bearer-token");
    }

    let cfg = BroomieConfig {
        prometheus: PrometheusDaemonConfig {
            enabled: true,
            bind: prom_addr.to_string(),
            require_auth_on_non_loopback: true,
            bearer_token_env: Some(env_name.to_string()),
        },
        ..BroomieConfig::default()
    };
    cfg.save(&paths).unwrap();

    let backend = std::sync::Arc::new(RealCoreBackend::new_with_paths(paths.clone()).unwrap());
    #[cfg(unix)]
    let socket_path = tmp.path().join("sock/daemon.sock");
    #[cfg(windows)]
    let socket_path = std::path::PathBuf::from(format!(
        r"\\.\pipe\broomie-test-prometheus-{}-{}",
        std::process::id(),
        tmp.path().file_name().unwrap().to_string_lossy()
    ));
    let endpoint = broomie_core::daemon::DaemonEndpoint {
        socket_path,
        lock_path: tmp.path().join("sock/daemon.lock"),
    };
    let shutdown = CancellationToken::new();
    let server = DaemonServer::bind_with_options(
        DaemonServerConfig {
            endpoint: endpoint.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: true,
        },
        backend,
        None,
        shutdown.clone(),
    )
    .await
    .expect("bind daemon");

    let srv_handle = tokio::spawn(async move { server.serve().await });

    // Wait briefly for the Prometheus listener inside DaemonServer::serve to bind
    let mut connected = None;
    for _ in 0..80 {
        if let Ok(stream) = tokio::net::TcpStream::connect(prom_addr).await {
            connected = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut unauth_stream = connected.expect("daemon prometheus server listening");
    unauth_stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut unauth_resp = String::new();
    unauth_stream
        .read_to_string(&mut unauth_resp)
        .await
        .unwrap();
    assert!(
        unauth_resp.starts_with("HTTP/1.1 401"),
        "expected 401 without bearer token, got: {unauth_resp}"
    );

    let mut auth_stream = tokio::net::TcpStream::connect(prom_addr).await.unwrap();
    auth_stream
        .write_all(
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer m4-super-secret-bearer-token\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut auth_resp = String::new();
    auth_stream.read_to_string(&mut auth_resp).await.unwrap();
    assert!(
        auth_resp.starts_with("HTTP/1.1 200"),
        "expected 200 with bearer token, got: {auth_resp}"
    );
    assert!(auth_resp.contains("broomie_"));

    let mut health_stream = tokio::net::TcpStream::connect(prom_addr).await.unwrap();
    health_stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut health_resp = String::new();
    health_stream
        .read_to_string(&mut health_resp)
        .await
        .unwrap();
    assert!(health_resp.starts_with("HTTP/1.1 200"));

    shutdown.cancel();
    drop(tokio::time::timeout(Duration::from_secs(5), srv_handle).await);
    drop(fs::remove_file(&endpoint.lock_path));
    // SAFETY: test-local unique env var cleanup after daemon task shutdown.
    unsafe {
        std::env::remove_var(env_name);
    }
}

#[test]
fn github_action_yml_contains_sha256_verification_and_ci_clean_inputs() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.parent().unwrap().parent().unwrap();
    let action_yml = fs::read_to_string(root.join("packaging/github-action/action.yml"))
        .expect("read action.yml");
    assert!(action_yml.contains("target-free-gb:"));
    assert!(action_yml.contains("dry-run:"));
    assert!(action_yml.contains("github-summary:"));
    assert!(action_yml.contains("SHA256SUMS.txt"));
    assert!(action_yml.contains("ci-clean"));
}
