#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use broomie_core::BroomieConfig;
use broomie_core::platform::StandardPaths;
use broomie_core::recovery::{
    AcrStitchOptions, EmergencyEvacuationPlan, MdatStrategy, SecretRecoveryKey, UnlockCredential,
};
use broomie_core::storage::StorageDb;
use broomie_core::{BroomieError, CoreBackend, CoreCommand, RealCoreBackend};
#[cfg(unix)]
use broomie_mcp::TOOL_SYSTEM_HEALTH;
use broomie_mcp::{handle_json_rpc_line, list_tools};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn rpc(backend: &Arc<dyn CoreBackend>, payload: Value) -> Value {
    let line = serde_json::to_string(&payload).expect("serialize JSON-RPC request");
    let resp = handle_json_rpc_line(&line, backend)
        .await
        .expect("expected JSON-RPC response");
    serde_json::from_str(&resp).expect("valid JSON-RPC response")
}

fn snapshot_tree_no_shm_wal(root: &Path) -> Vec<(PathBuf, bool, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, bool, Vec<u8>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read_dir")
            .collect::<Result<Vec<_>, _>>()
            .expect("dir entries");
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("-shm") || n.ends_with("-wal"))
            {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).expect("metadata");
            if meta.is_dir() {
                out.push((path.clone(), true, Vec::new()));
                walk(&path, out);
            } else {
                let bytes = std::fs::read(&path).expect("read file");
                out.push((path, false, bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

#[tokio::test]
async fn v14_all_41_tools_remain_strictly_read_only_and_isolated() {
    let tools = list_tools();
    assert_eq!(tools.len(), 60, "expected strictly 60 canonical MCP tools");

    for tool in &tools {
        assert!(tool.annotations.read_only_hint, "{}", tool.name);
        assert!(!tool.annotations.destructive_hint, "{}", tool.name);
        assert!(tool.annotations.idempotent_hint, "{}", tool.name);
        assert!(!tool.annotations.open_world_hint, "{}", tool.name);
        assert_eq!(
            tool.input_schema["additionalProperties"].as_bool(),
            Some(false),
            "{} must enforce additionalProperties: false",
            tool.name
        );
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml =
        std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        !cargo_toml.contains("broomie-helper") && !cargo_toml.contains("broomie_helper"),
        "broomie-mcp/Cargo.toml must have zero broomie-helper dependency"
    );

    for rel in [
        "src/lib.rs",
        "src/tools.rs",
        "src/server.rs",
        "src/protocol.rs",
        "src/error.rs",
        "src/resources.rs",
        "src/prompts.rs",
    ] {
        let src = std::fs::read_to_string(manifest_dir.join(rel)).expect("read src file");
        let scrubbed = src.replace("broomie_helper_status", "");
        for forbidden in [
            "broomie_helper",
            "HelperClient",
            "CoreCommand::UnlockEncryptedVolume",
            "CoreCommand::CloseUnlockedVolume",
            "CoreCommand::RollbackSnapperSnapshot",
            "CoreCommand::ExportRmaDiagnosticBundle",
            "CoreCommand::ExecuteEmergencyEvacuation",
            "CoreCommand::StitchCameraVideoAcr",
            "CoreCommand::RepairMp4Streaming",
            "CoreCommand::ApplyRemoteUpgrade",
            "CoreCommand::ApplyDdrescueFillMode",
            "CoreCommand::GenerateDdrescueDomainMapfile",
            "CoreCommand::ScanRemoteDiskSsh",
            "CoreCommand::PlanRemoteUpgrade",
            "CoreCommand::RunEcmpTraceroute",
            "CoreCommand::RenderPrometheusMetrics",
            "CoreCommand::SleepApp",
            "CoreCommand::WakeApp",
            "CoreCommand::WipeFreeSpace",
            "CoreCommand::QuarantineFile",
            "CoreCommand::RestoreQuarantinedFile",
            "CoreCommand::PurgeQuarantinedFile",
        ] {
            assert!(
                !scrubbed.contains(forbidden) && !src.contains("broomie_helper::"),
                "{rel} must never reference or invoke `{forbidden}`"
            );
        }
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());
    for (idx, disallowed_tool) in [
        "broomie_unlock_encrypted_volume",
        "broomie_close_unlocked_volume",
        "broomie_rollback_snapper",
        "broomie_export_rma_bundle",
        "broomie_execute_evacuation",
        "broomie_stitch_camera_acr",
        "broomie_repair_mp4",
        "broomie_remote_upgrade",
        "broomie_remote_ssh_analyze",
        "broomie_ddrescue_fill_mode",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !tools.iter().any(|t| t.name == *disallowed_tool),
            "disallowed v0.14.0 tool '{disallowed_tool}' must not be listed"
        );
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 9000 + idx,
                "method": "tools/call",
                "params": { "name": disallowed_tool, "arguments": {} }
            }),
        )
        .await;
        assert!(
            resp["error"].is_object() || resp["result"]["isError"] == true,
            "disallowed v0.14.0 tool '{disallowed_tool}' must fail closed: {resp}"
        );
    }
}

#[tokio::test]
async fn v14_read_only_backend_rejects_all_mutating_and_decrypting_commands() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let src_dir = tmp.path().join("src_mount");
    let out_dir = tmp.path().join("out_dest");
    std::fs::create_dir_all(&home).expect("mkdir home");
    std::fs::create_dir_all(&src_dir).expect("mkdir src_mount");
    std::fs::create_dir_all(&out_dir).expect("mkdir out_dest");

    let img_path = tmp.path().join("sample.img");
    let map_path = tmp.path().join("sample.map");
    let ref_path = tmp.path().join("ref.mp4");
    let broken_path = tmp.path().join("broken.mp4");
    std::fs::write(&img_path, vec![0_u8; 4096]).expect("write img");
    std::fs::write(&map_path, b"0x00000000  0x00001000  -\n").expect("write map");
    std::fs::write(&ref_path, b"ftypisom").expect("write ref");
    std::fs::write(&broken_path, b"mdat").expect("write broken");

    let paths = StandardPaths::for_home(home.clone());
    {
        let _db = StorageDb::open(&paths.broomie_telemetry_db()).expect("seed telemetry.db");
    }

    let before_tree = snapshot_tree_no_shm_wal(tmp.path());
    let ro_backend =
        RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("read-only backend");
    assert!(ro_backend.is_read_only());

    let evacuation_plan = EmergencyEvacuationPlan {
        device_id: "/dev/sda".to_string(),
        source_mount: src_dir.clone(),
        dest_dir: Some(out_dir.clone()),
        destination_check: None,
        items: Vec::new(),
        total_bytes: 0,
        critical_count: 0,
        documents_count: 0,
        warnings: Vec::new(),
    };

    let disallowed_commands: Vec<(&str, CoreCommand)> = vec![
        (
            "UnlockEncryptedVolume",
            CoreCommand::UnlockEncryptedVolume {
                source_path: img_path.clone(),
                partition_offset: None,
                partition_length: None,
                credential: UnlockCredential::Passphrase(SecretRecoveryKey::new(
                    "test-pass".to_string(),
                )),
            },
        ),
        (
            "CloseUnlockedVolume",
            CoreCommand::CloseUnlockedVolume {
                session_id: "unlock-0".to_string(),
            },
        ),
        (
            "RollbackSnapperSnapshot",
            CoreCommand::RollbackSnapperSnapshot {
                config_name: "root".to_string(),
                snapshot_id: 42,
                dry_run: false,
            },
        ),
        (
            "ExportRmaDiagnosticBundle",
            CoreCommand::ExportRmaDiagnosticBundle {
                out_path: out_dir.join("rma_bundle.zip"),
                device_id: None,
            },
        ),
        (
            "ExecuteEmergencyEvacuation",
            CoreCommand::ExecuteEmergencyEvacuation {
                plan: Box::new(evacuation_plan),
                dest_dir: out_dir.clone(),
                allow_unknown_destination: true,
                include_disk_image_fallback: false,
                dry_run: false,
            },
        ),
        (
            "StitchCameraVideoAcr",
            CoreCommand::StitchCameraVideoAcr {
                source_path: img_path.clone(),
                output_dir: out_dir.clone(),
                options: AcrStitchOptions {
                    dry_run: false,
                    ..Default::default()
                },
                unlocked_session_id: None,
            },
        ),
        (
            "RepairMp4Streaming",
            CoreCommand::RepairMp4Streaming {
                broken_path,
                reference_path: ref_path,
                output_path: out_dir.join("repaired.mp4"),
                strategy: MdatStrategy::InterleavedAvScan,
                dry_run: false,
            },
        ),
        (
            "ApplyRemoteUpgrade",
            CoreCommand::ApplyRemoteUpgrade {
                hosts: vec!["homelab.local".to_string()],
                pre_hook: None,
                post_hook: None,
                confirmed: true,
                dry_run: false,
            },
        ),
        (
            "ApplyDdrescueFillMode",
            CoreCommand::ApplyDdrescueFillMode {
                image_path: img_path.clone(),
                mapfile_path: map_path.clone(),
                marker: "BADSECT!".to_string(),
                dry_run: false,
            },
        ),
        (
            "GenerateDdrescueDomainMapfile",
            CoreCommand::GenerateDdrescueDomainMapfile {
                source_path: img_path,
                output_mapfile_path: out_dir.join("domain.map"),
                rescue_allocated_only: true,
                unlocked_session_id: None,
            },
        ),
    ];

    for (label, cmd) in disallowed_commands {
        let (tx, _rx) = mpsc::channel(8);
        let err = ro_backend
            .execute(cmd, tx, CancellationToken::new())
            .await
            .expect_err(&format!("{label} must be rejected in read-only mode"));
        assert!(
            matches!(err, BroomieError::ReadOnly(_)),
            "expected BroomieError::ReadOnly for {label}, got: {err:?}"
        );
    }

    drop(ro_backend);
    let after_tree = snapshot_tree_no_shm_wal(tmp.path());
    assert_eq!(
        before_tree, after_tree,
        "rejected v0.14.0 mutators must leave zero bytes modified on disk"
    );
    assert!(!paths.data_dir.join("proposal.key").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn v14_read_only_mcp_never_writes_or_touches_helper_socket() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    let tmp = if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && Path::new(&runtime_dir).as_os_str().len() <= 64
        && Path::new(&runtime_dir).is_dir()
        && let Ok(td) = tempfile::Builder::new()
            .prefix("v14-mcp-iso-")
            .tempdir_in(&runtime_dir)
    {
        td
    } else if let Ok(td) = tempfile::Builder::new()
        .prefix("v14-mcp-iso-")
        .tempdir_in("/tmp")
    {
        td
    } else {
        tempfile::Builder::new()
            .prefix("v14-mcp-iso-")
            .tempdir()
            .expect("short tempdir")
    };
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir).expect("mkdir sock");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let sock_path = sock_dir.join("helper.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind decoy socket");
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 600");

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let accept_task = tokio::spawn(async move {
        let deadline = tokio::time::sleep(Duration::from_millis(1200));
        tokio::pin!(deadline);
        tokio::select! {
            _ = &mut deadline => {}
            res = listener.accept() => {
                if res.is_ok() {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    });

    let home_tmp = tempfile::tempdir().expect("home tempdir");
    let home = home_tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    let cfg = BroomieConfig {
        helper_opt_in_enabled: true,
        prometheus_bind: Some("127.0.0.1:9100".to_string()),
        ..Default::default()
    };
    cfg.save(&paths).expect("save config");

    let before = snapshot_tree_no_shm_wal(&home);
    let ro_backend: Arc<dyn CoreBackend> =
        Arc::new(RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro backend"));

    let resp = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": TOOL_SYSTEM_HEALTH, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(resp["result"]["isError"], false, "{resp}");

    drop(ro_backend);
    let after = snapshot_tree_no_shm_wal(&home);
    assert_eq!(before, after, "read-only MCP call wrote to disk");
    assert!(!paths.data_dir.join("proposal.key").exists());

    drop(accept_task.await);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "broomie-mcp must never connect to broomie-helper"
    );
}
