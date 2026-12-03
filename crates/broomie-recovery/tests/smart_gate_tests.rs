use std::path::Path;

use broomie_recovery::{
    DriveSmartStatus, RecoveryError, RecoveryScanConfig, RecoverySourceKind, ScanCategories,
    ScanMode, enforce_smart_recovery_gate, evaluate_smartctl_json_status,
    probe_source_smart_status, scan_source,
};
use tempfile::NamedTempFile;
use tokio_util::sync::CancellationToken;

#[test]
fn img_and_regular_files_are_exempt_from_smart_gate() {
    let tmp_img = NamedTempFile::with_suffix(".img").expect("create temp .img");
    let status = probe_source_smart_status(tmp_img.path());
    assert_eq!(status, DriveSmartStatus::Healthy);
    assert!(enforce_smart_recovery_gate(tmp_img.path(), &status, false).is_ok());

    // Even a regular file without `.img` extension is a file image, not a physical drive.
    let tmp_bin = NamedTempFile::with_suffix(".bin").expect("create temp .bin");
    let bin_status = probe_source_smart_status(tmp_bin.path());
    assert_eq!(bin_status, DriveSmartStatus::Healthy);
    assert!(enforce_smart_recovery_gate(tmp_bin.path(), &bin_status, false).is_ok());

    // Non-existent `.img` path is also recognized as an image path exemption.
    let synthetic_img = Path::new("/tmp/nonexistent-broomie-recovery-fixture.img");
    assert_eq!(
        probe_source_smart_status(synthetic_img),
        DriveSmartStatus::Healthy
    );
}

#[test]
fn failing_drive_is_hard_blocked_unless_explicitly_overridden() {
    let dev = Path::new("/dev/sdb");
    let failing = DriveSmartStatus::Failing {
        reasons: vec![
            "ATA ID 197 Current_Pending_Sector = 3 (> 0)".to_string(),
            "ATA ID 5 Reallocated_Sector_Ct = 14 (>= 10)".to_string(),
        ],
    };

    // Blocked when allow_failing_drive == false
    let blocked = enforce_smart_recovery_gate(dev, &failing, false);
    match blocked {
        Err(RecoveryError::FailingDriveBlocked { source, reasons }) => {
            assert_eq!(source, dev);
            assert_eq!(reasons.len(), 2);
            let msg = RecoveryError::FailingDriveBlocked { source, reasons }.to_string();
            assert!(
                msg.contains(".img") && msg.contains("--allow-failing-drive"),
                "expected actionable guidance in error message: {msg}"
            );
        }
        other => panic!("expected FailingDriveBlocked, got {other:?}"),
    }

    // Explicit override allows proceeding
    let allowed = enforce_smart_recovery_gate(dev, &failing, true);
    assert!(allowed.is_ok());
}

#[test]
fn warning_healthy_and_unavailable_statuses_do_not_block_recovery() {
    let dev = Path::new("/dev/nvme0n1");

    let warning = DriveSmartStatus::Warning {
        reasons: vec!["ATA ID 5 Reallocated_Sector_Ct = 2 (> 0)".to_string()],
    };
    assert!(enforce_smart_recovery_gate(dev, &warning, false).is_ok());
    assert!(enforce_smart_recovery_gate(dev, &DriveSmartStatus::Healthy, false).is_ok());
    assert!(enforce_smart_recovery_gate(dev, &DriveSmartStatus::Unavailable, false).is_ok());
}

#[test]
fn evaluate_smartctl_json_status_enforces_backblaze_and_nvme_thresholds() {
    let healthy_sata = r#"{
        "smart_status": { "passed": true },
        "temperature": { "current": 36 },
        "ata_smart_attributes": {
            "table": [
                { "id": 5, "value": 100, "raw": { "value": 0 } },
                { "id": 187, "value": 100, "raw": { "value": 0 } },
                { "id": 188, "value": 100, "raw": { "value": 0 } },
                { "id": 197, "value": 100, "raw": { "value": 0 } },
                { "id": 198, "value": 100, "raw": { "value": 0 } }
            ]
        }
    }"#;
    assert_eq!(
        evaluate_smartctl_json_status(healthy_sata),
        DriveSmartStatus::Healthy
    );

    let warning_sata = r#"{
        "smart_status": { "passed": true },
        "ata_smart_attributes": {
            "table": [
                { "id": 5, "value": 99, "raw": { "value": 2 } },
                { "id": 188, "value": 100, "raw": { "value": 1 } }
            ]
        }
    }"#;
    assert!(matches!(
        evaluate_smartctl_json_status(warning_sata),
        DriveSmartStatus::Warning { .. }
    ));

    let failing_id198 = r#"{
        "smart_status": { "passed": true },
        "ata_smart_attributes": {
            "table": [
                { "id": 198, "value": 99, "raw": { "value": 1 } }
            ]
        }
    }"#;
    assert!(matches!(
        evaluate_smartctl_json_status(failing_id198),
        DriveSmartStatus::Failing { .. }
    ));

    let failing_nvme_spare = r#"{
        "smart_status": { "passed": true },
        "nvme_smart_health_information_log": {
            "critical_warning": 0,
            "available_spare": 9,
            "media_errors": 0,
            "percentage_used": 40
        }
    }"#;
    assert!(matches!(
        evaluate_smartctl_json_status(failing_nvme_spare),
        DriveSmartStatus::Failing { .. }
    ));

    let failing_nvme_media = r#"{
        "smart_status": { "passed": true },
        "nvme_smart_health_information_log": {
            "critical_warning": 0,
            "available_spare": 100,
            "media_errors": 1
        }
    }"#;
    assert!(matches!(
        evaluate_smartctl_json_status(failing_nvme_media),
        DriveSmartStatus::Failing { .. }
    ));

    assert_eq!(
        evaluate_smartctl_json_status("not json"),
        DriveSmartStatus::Unavailable
    );
    assert_eq!(
        evaluate_smartctl_json_status("{}"),
        DriveSmartStatus::Unavailable
    );
}

#[test]
fn scan_source_on_image_remains_unblocked_by_smart_gate() {
    let tmp_img = NamedTempFile::with_suffix(".img").expect("create temp .img");
    std::fs::write(tmp_img.path(), vec![0u8; 4096]).expect("write zeroed image");

    let cfg = RecoveryScanConfig {
        source_path: tmp_img.path().to_path_buf(),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: Some(10),
        max_file_size: None,
        include_resident_data: false,
    };
    let cancel = CancellationToken::new();
    let res = scan_source(&cfg, &cancel, |_| {}, |_| {});
    assert!(res.is_ok(), "image scan should not be blocked: {res:?}");
}
