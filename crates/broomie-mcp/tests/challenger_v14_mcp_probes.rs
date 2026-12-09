#![allow(clippy::unwrap_used, clippy::expect_used)]

use broomie_core::platform::StandardPaths;
use broomie_core::recovery::{
    AcrStitchOptions, EmergencyEvacuationPlan, MdatStrategy, SecretRecoveryKey, UnlockCredential,
};
use broomie_core::{BroomieError, CoreBackend, CoreCommand, RealCoreBackend};
use broomie_mcp::list_tools;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[test]
fn challenger_v14_mcp_remains_54_strictly_read_only_tools() {
    let tools = list_tools();
    assert_eq!(
        tools.len(),
        59,
        "broomie-mcp must expose 59 canonical tools"
    );
    for tool in &tools {
        assert!(tool.annotations.read_only_hint, "{}", tool.name);
        assert!(!tool.annotations.destructive_hint, "{}", tool.name);
        assert_eq!(
            tool.input_schema["additionalProperties"].as_bool(),
            Some(false),
            "{}",
            tool.name
        );
        assert_eq!(
            tool.output_schema["type"].as_str(),
            Some("object"),
            "{}",
            tool.name
        );
    }
}

#[tokio::test]
async fn challenger_v14_real_read_only_backend_rejects_v14_mutators_and_unlock() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&home).expect("mkdir home");
    std::fs::create_dir_all(&out_dir).expect("mkdir out");

    let img_path = tmp.path().join("disk.img");
    let map_path = tmp.path().join("disk.map");
    let ref_path = tmp.path().join("ref.mp4");
    let broken_path = tmp.path().join("broken.mp4");
    std::fs::write(&img_path, vec![0u8; 4096]).expect("write img");
    std::fs::write(&map_path, b"0x0 0x1000 -\n").expect("write map");
    std::fs::write(&ref_path, b"ftypisom").expect("write ref");
    std::fs::write(&broken_path, b"mdat").expect("write broken");

    let paths = StandardPaths::for_home(home);
    let ro = RealCoreBackend::new_read_only_with_paths(paths).expect("read-only backend");
    assert!(ro.is_read_only());

    let plan = EmergencyEvacuationPlan {
        device_id: "/dev/sda".to_string(),
        source_mount: tmp.path().to_path_buf(),
        dest_dir: Some(out_dir.clone()),
        destination_check: None,
        items: Vec::new(),
        total_bytes: 0,
        critical_count: 0,
        documents_count: 0,
        warnings: Vec::new(),
    };

    let cmds = vec![
        CoreCommand::UnlockEncryptedVolume {
            source_path: img_path.clone(),
            partition_offset: None,
            partition_length: None,
            credential: UnlockCredential::Passphrase(SecretRecoveryKey::new("secret".into())),
        },
        CoreCommand::CloseUnlockedVolume {
            session_id: "unlock-0".to_string(),
        },
        CoreCommand::GenerateDdrescueDomainMapfile {
            source_path: img_path.clone(),
            output_mapfile_path: out_dir.join("dom.map"),
            rescue_allocated_only: true,
            unlocked_session_id: None,
        },
        CoreCommand::ApplyDdrescueFillMode {
            image_path: img_path.clone(),
            mapfile_path: map_path,
            marker: "BAD".to_string(),
            dry_run: false,
        },
        CoreCommand::RepairMp4Streaming {
            broken_path,
            reference_path: ref_path,
            output_path: out_dir.join("fixed.mp4"),
            strategy: MdatStrategy::InterleavedAvScan,
            dry_run: false,
        },
        CoreCommand::RollbackSnapperSnapshot {
            config_name: "root".to_string(),
            snapshot_id: 10,
            dry_run: false,
        },
        CoreCommand::ExportRmaDiagnosticBundle {
            out_path: out_dir.join("rma.zip"),
            device_id: None,
        },
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: Box::new(plan),
            dest_dir: out_dir.clone(),
            allow_unknown_destination: true,
            include_disk_image_fallback: false,
            dry_run: false,
        },
        CoreCommand::StitchCameraVideoAcr {
            source_path: img_path,
            output_dir: out_dir,
            options: AcrStitchOptions {
                dry_run: false,
                ..Default::default()
            },
            unlocked_session_id: None,
        },
        CoreCommand::ApplyRemoteUpgrade {
            hosts: vec!["nas.local".to_string()],
            pre_hook: None,
            post_hook: None,
            confirmed: true,
            dry_run: false,
        },
    ];

    for cmd in cmds {
        let (tx, _rx) = mpsc::channel(8);
        let res = ro.execute(cmd, tx, CancellationToken::new()).await;
        assert!(
            matches!(res, Err(BroomieError::ReadOnly(_))),
            "expected ReadOnly error, got: {res:?}"
        );
    }
}
