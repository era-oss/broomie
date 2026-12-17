use std::path::PathBuf;
use std::time::Instant;

use broomie_monitor::{
    DiskStats, HealthGrade, ResourceSnapshot, SmartHealthGrade, SmartPredictiveReport,
    SmartProtocol, TopProcessEntry, apply_smart_predictive_reports, apply_smart_trend_to_report,
    build_smart_story_report, compute_health_score, compute_health_score_with_smart_reports,
    compute_smart_trend, export_rma_diagnostic_bundle, grade_smart_report,
    parse_smartctl_predictive_json, probe_ssd_trim_and_benchmark, render_rma_pdf_bytes,
    sample_smart_predictive_reports,
};
use chrono::Utc;

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: f64 = 1024.0 * 1024.0;

fn healthy_snapshot() -> ResourceSnapshot {
    ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: 10.0,
        cpu_per_core: vec![10.0; 4],
        load_avg: [0.4, 0.4, 0.3],
        mem_total_bytes: 32 * GIB,
        mem_used_bytes: 8 * GIB,
        mem_available_bytes: 24 * GIB,
        swap_total_bytes: 8 * GIB,
        swap_used_bytes: 0,
        net_rx_bytes_per_sec: 1024.0,
        net_tx_bytes_per_sec: 1024.0,
        net_total_rx_bytes: 1000,
        net_total_tx_bytes: 1000,
        disks: vec![DiskStats {
            name: "/dev/nvme0n1p2".to_string(),
            mount_point: PathBuf::from("/"),
            total_bytes: 500 * GIB,
            available_bytes: 350 * GIB,
            read_bytes_per_sec: 2.0 * MIB,
            write_bytes_per_sec: 1.0 * MIB,
        }],
        top_processes: vec![TopProcessEntry {
            pid: 10,
            name: "rust".to_string(),
            cpu_percent: 2.0,
            mem_bytes: 64 * 1024 * 1024,
            disk_write_bytes_per_sec: 0.0,
            energy_impact_score: None,
            ..Default::default()
        }],
        process_energy: Vec::new(),
        cpu_temp_celsius: Some(48.0),
        gpu_temp_celsius: None,
        gpu_usage_percent: None,
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    }
}

#[test]
fn smartctl_predictive_sata_and_nvme_integration() {
    let sata_failing_id5 = r#"{
        "device": { "name": "/dev/sda", "type": "sat", "protocol": "ATA" },
        "model_name": "Seagate Barracuda 2TB",
        "smart_status": { "passed": true },
        "ata_smart_attributes": {
            "table": [
                { "id": 5, "value": 95, "raw": { "value": 10, "string": "10" } },
                { "id": 187, "value": 100, "raw": { "value": 0, "string": "0" } },
                { "id": 188, "value": 100, "raw": { "value": 0, "string": "0" } },
                { "id": 197, "value": 100, "raw": { "value": 0, "string": "0" } },
                { "id": 198, "value": 100, "raw": { "value": 0, "string": "0" } }
            ]
        }
    }"#;
    let rep = parse_smartctl_predictive_json("/dev/sda", sata_failing_id5)
        .expect("parse SATA failing ID 5");
    assert_eq!(rep.grade, SmartHealthGrade::Failing);
    assert!(rep.recommend_image_first);

    let nvme_warn = r#"{
        "device": { "name": "/dev/nvme0", "type": "nvme", "protocol": "NVMe" },
        "model_name": "NVMe Hot Drive",
        "smart_status": { "passed": true },
        "nvme_smart_health_information_log": {
            "critical_warning": 0,
            "temperature": 67,
            "available_spare": 100,
            "percentage_used": 20,
            "media_errors": 0
        }
    }"#;
    let warn_rep =
        parse_smartctl_predictive_json("/dev/nvme0", nvme_warn).expect("parse NVMe warn");
    assert_eq!(warn_rep.grade, SmartHealthGrade::Warning);
    assert!(!warn_rep.recommend_image_first);

    assert_eq!(parse_smartctl_predictive_json("/dev/sda", "{}"), None);
    assert_eq!(
        parse_smartctl_predictive_json("/dev/sda", "not valid json"),
        None
    );
}

#[test]
fn grade_smart_report_and_trend_cover_all_thresholds() {
    let mut r = SmartPredictiveReport {
        device_id: "/dev/sda".to_string(),
        model: "Test Disk".to_string(),
        protocol: SmartProtocol::Sata,
        ..SmartPredictiveReport::default()
    };
    grade_smart_report(&mut r, None);
    assert_eq!(r.grade, SmartHealthGrade::Unknown);

    // Explicit smart_passed = true with zero error counters => Healthy
    r.reallocated_sectors = Some(0);
    grade_smart_report(&mut r, Some(true));
    assert_eq!(r.grade, SmartHealthGrade::Healthy);

    // Worsening pending_sectors trend => Warning (or Failing if pending > 0)
    let prev = r.clone();
    r.reallocated_sectors = Some(1);
    grade_smart_report(&mut r, Some(true));
    assert_eq!(r.grade, SmartHealthGrade::Warning);

    let mut curr = prev.clone();
    curr.reallocated_sectors = Some(2);
    let trend = compute_smart_trend(&prev, &curr);
    assert!(trend.worsening);
    apply_smart_trend_to_report(&mut curr, &trend);
    assert_eq!(curr.grade, SmartHealthGrade::Warning);

    // smart_passed = Some(false) => Failing even if counters are absent
    let mut failed_flag = SmartPredictiveReport {
        device_id: "/dev/sdb".to_string(),
        model: "FailFlag".to_string(),
        protocol: SmartProtocol::Sas,
        ..SmartPredictiveReport::default()
    };
    grade_smart_report(&mut failed_flag, Some(false));
    assert_eq!(failed_flag.grade, SmartHealthGrade::Failing);
    assert!(failed_flag.recommend_image_first);
}

#[test]
fn health_scoring_integrates_predictive_smart_warning_and_failing_grades() {
    let snap = healthy_snapshot();
    let baseline = compute_health_score(&snap, 0);
    assert_eq!(baseline.grade, HealthGrade::Healthy);

    let healthy_report = SmartPredictiveReport {
        device_id: "/dev/nvme0".to_string(),
        model: "Clean NVMe".to_string(),
        protocol: SmartProtocol::Nvme,
        grade: SmartHealthGrade::Healthy,
        ..SmartPredictiveReport::default()
    };
    let with_ok = compute_health_score_with_smart_reports(
        &snap,
        0,
        None,
        std::slice::from_ref(&healthy_report),
    );
    assert_eq!(with_ok.score, baseline.score);
    assert!(with_ok.warnings.is_empty());

    let warning_report = SmartPredictiveReport {
        device_id: "/dev/sda".to_string(),
        model: "Warn SATA".to_string(),
        protocol: SmartProtocol::Sata,
        grade: SmartHealthGrade::Warning,
        reallocated_sectors: Some(2),
        reasons: vec!["ATA ID 5 Reallocated_Sector_Ct = 2 (> 0)".to_string()],
        ..SmartPredictiveReport::default()
    };
    let with_warn = compute_health_score_with_smart_reports(
        &snap,
        0,
        None,
        std::slice::from_ref(&warning_report),
    );
    assert!(with_warn.score <= 64);
    assert_eq!(with_warn.grade, HealthGrade::Warning);
    assert!(
        with_warn
            .warnings
            .iter()
            .any(|w| w.contains("Warning") && w.contains("/dev/sda"))
    );

    let failing_report = SmartPredictiveReport {
        device_id: "/dev/sdb".to_string(),
        model: "Dying SATA".to_string(),
        protocol: SmartProtocol::Sata,
        grade: SmartHealthGrade::Failing,
        pending_sectors: Some(3),
        reasons: vec!["ATA ID 197 Current_Pending_Sector = 3 (> 0)".to_string()],
        recommend_image_first: true,
        ..SmartPredictiveReport::default()
    };
    let mut with_fail = baseline.clone();
    apply_smart_predictive_reports(&mut with_fail, &[warning_report, failing_report]);
    assert!(with_fail.score <= 44);
    assert_eq!(with_fail.grade, HealthGrade::Critical);
    assert!(
        with_fail
            .warnings
            .iter()
            .any(|w| w.contains("Critical") && w.contains("/dev/sdb") && w.contains("image"))
    );
}

#[test]
fn sample_smart_predictive_reports_completes_within_budget() {
    let start = Instant::now();
    let reports = sample_smart_predictive_reports();
    let elapsed = start.elapsed();
    let is_ci = std::env::var_os("CI").is_some();
    let max_secs = match (cfg!(windows), is_ci) {
        (true, true) => 15.0,
        (true, false) => 6.0,
        (false, true) => 10.0,
        (false, false) => 3.5,
    };
    assert!(
        elapsed.as_secs_f64() <= max_secs,
        "sample_smart_predictive_reports took too long: {elapsed:?}"
    );
    let serialized = serde_json::to_string(&reports);
    assert!(serialized.is_ok());
}

#[test]
fn drivedx_story_rma_pdf_bundle_and_trim_benchmark_integration() {
    let nvme_json = r#"{
        "device": { "name": "/dev/nvme0", "type": "nvme", "protocol": "NVMe" },
        "model_name": "Samsung SSD 990 PRO 2TB",
        "smart_status": { "passed": true },
        "power_on_time": { "hours": 4800 },
        "nvme_smart_health_information_log": {
            "critical_warning": 0,
            "temperature": 42,
            "available_spare": 100,
            "percentage_used": 20,
            "data_units_written": 39062500,
            "media_errors": 0
        }
    }"#;
    let rep = parse_smartctl_predictive_json("/dev/nvme0", nvme_json).expect("parse nvme");
    assert_eq!(rep.power_on_hours, Some(4800));
    assert!((rep.data_units_written_tb.expect("tbw") - 20.0).abs() < 1e-6);

    let story = build_smart_story_report(&rep);
    // ((100 - 20) / 20) * (4800 / 24) = 4 * 200 = 800 days
    assert_eq!(story.estimated_lifetime_left_days, Some(800));
    let pdf = render_rma_pdf_bytes(std::slice::from_ref(&story));
    assert!(pdf.starts_with(b"%PDF-1.4\n"));

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let bundle_path =
        export_rma_diagnostic_bundle(&tmp.path().join("rma.zip"), &[story]).expect("zip");
    assert!(bundle_path.is_file());

    let bench_dir = tmp.path().join("bench");
    std::fs::create_dir_all(&bench_dir).expect("bench dir");
    let skipped =
        probe_ssd_trim_and_benchmark("/dev/sda", SmartHealthGrade::Failing, Some(&bench_dir))
            .expect("refuse failing drive");
    assert!(skipped.benchmark_skipped_reason.is_some());
    assert_eq!(std::fs::read_dir(&bench_dir).expect("read dir").count(), 0);
}
