use std::path::PathBuf;

use broomie_monitor::{
    DiskStats, HealthFactor, HealthGrade, ResourceSnapshot, SystemHealthScore, TopProcessEntry,
    compute_health_score,
};
use chrono::Utc;

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: f64 = 1024.0 * 1024.0;

fn base_healthy_snapshot() -> ResourceSnapshot {
    ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: 12.0,
        cpu_per_core: vec![10.0, 14.0, 11.0, 13.0, 12.0, 10.0, 12.0, 14.0],
        load_avg: [0.8, 0.7, 0.6],
        mem_total_bytes: 32 * GIB,
        mem_used_bytes: 10 * GIB,
        mem_available_bytes: 22 * GIB,
        swap_total_bytes: 8 * GIB,
        swap_used_bytes: 0,
        net_rx_bytes_per_sec: 1024.0,
        net_tx_bytes_per_sec: 512.0,
        net_total_rx_bytes: 100_000,
        net_total_tx_bytes: 50_000,
        disks: vec![DiskStats {
            name: "/dev/nvme0n1p2".to_string(),
            mount_point: PathBuf::from("/"),
            total_bytes: 500 * GIB,
            available_bytes: 300 * GIB,
            read_bytes_per_sec: 5.0 * MIB,
            write_bytes_per_sec: 2.0 * MIB,
        }],
        top_processes: vec![TopProcessEntry {
            pid: 101,
            name: "cargo".to_string(),
            cpu_percent: 8.0,
            mem_bytes: 256 * 1024 * 1024,
            disk_write_bytes_per_sec: 1024.0,
            energy_impact_score: None,
            ..Default::default()
        }],
        process_energy: Vec::new(),
        cpu_temp_celsius: Some(52.0),
        gpu_temp_celsius: Some(46.0),
        gpu_usage_percent: Some(5.0),
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    }
}

fn find_factor<'a>(result: &'a SystemHealthScore, name: &str) -> &'a HealthFactor {
    match result.factors.iter().find(|f| f.name == name) {
        Some(factor) => factor,
        None => panic!("missing expected factor `{name}`"),
    }
}

#[test]
fn idle_healthy_machine_scores_healthy_with_no_warnings() {
    let snap = base_healthy_snapshot();
    let health = snap.health_score(0);

    assert_eq!(health, compute_health_score(&snap, 0));
    assert!(
        health.score >= 85,
        "expected healthy score >= 85, got {}",
        health.score
    );
    assert_eq!(health.grade, HealthGrade::Healthy);
    assert!(
        health.warnings.is_empty(),
        "expected no warnings on healthy machine, got {:?}",
        health.warnings
    );
    assert_eq!(health.factors.len(), 5);

    let max_sum: u8 = health.factors.iter().map(|f| f.max_score).sum();
    assert_eq!(max_sum, 100);
}

#[test]
fn critical_disk_exhaustion_caps_disk_and_overall_score() {
    let mut snap = base_healthy_snapshot();
    // 225 GiB total, 18 GiB free => 92.0% used and < 30 GiB free.
    snap.disks = vec![DiskStats {
        name: "/dev/nvme0n1p2".to_string(),
        mount_point: PathBuf::from("/"),
        total_bytes: 225 * GIB,
        available_bytes: 18 * GIB,
        read_bytes_per_sec: 0.0,
        write_bytes_per_sec: 0.0,
    }];

    let health = snap.health_score(0);
    let disk_factor = find_factor(&health, "Disk Space");

    assert!(
        disk_factor.score <= 4,
        "expected critical disk factor score <= 4, got {}",
        disk_factor.score
    );
    assert_eq!(disk_factor.status, HealthGrade::Critical);
    assert!(
        health.score <= 49,
        "expected critical disk to cap overall score <= 49, got {}",
        health.score
    );
    assert!(
        !health.warnings.is_empty(),
        "expected critical disk warning"
    );
    assert!(
        health
            .warnings
            .iter()
            .any(|w| w.contains("Critical") && w.contains("Disk")),
        "expected critical disk warning message, got {:?}",
        health.warnings
    );
}

#[test]
fn high_disk_percent_on_huge_volume_warns_without_critical_cap() {
    let mut snap = base_healthy_snapshot();
    // ~91.0% used (1220 / 1340 GiB), with 120 GiB free (>= 30 GiB).
    snap.disks = vec![DiskStats {
        name: "/dev/nvme1n1p1".to_string(),
        mount_point: PathBuf::from("/data"),
        total_bytes: 1340 * GIB,
        available_bytes: 120 * GIB,
        read_bytes_per_sec: 0.0,
        write_bytes_per_sec: 0.0,
    }];

    let health = snap.health_score(0);
    let disk_factor = find_factor(&health, "Disk Space");

    assert!(
        disk_factor.score > 4,
        "huge volume with 120 GiB free should not be hard-capped <= 4, got {}",
        disk_factor.score
    );
    assert_eq!(disk_factor.status, HealthGrade::Warning);
    assert!(
        health.score > 49,
        "huge volume with 120 GiB free should not be capped <= 49, got {}",
        health.score
    );
    assert!(
        health.warnings.iter().any(|w| w.contains("Disk Space")),
        "expected Disk Space warning, got {:?}",
        health.warnings
    );
}

#[test]
fn high_cpu_ram_thermal_throttle_and_agent_anomalies_score_critical() {
    let mut snap = base_healthy_snapshot();
    snap.cpu_total_percent = 96.0;
    snap.load_avg = [24.0, 18.0, 12.0];
    snap.mem_used_bytes = 31 * GIB; // ~96.9%
    snap.swap_used_bytes = 7 * GIB; // 87.5%
    snap.cpu_temp_celsius = Some(96.0);
    snap.disks[0].write_bytes_per_sec = 700.0 * MIB;

    let health = snap.health_score(4);

    assert_eq!(health.grade, HealthGrade::Critical);
    assert!(
        health.score < 45,
        "expected critical overall score < 45, got {}",
        health.score
    );
    assert_eq!(find_factor(&health, "CPU").status, HealthGrade::Critical);
    assert_eq!(
        find_factor(&health, "Memory & Swap").status,
        HealthGrade::Critical
    );
    assert_eq!(
        find_factor(&health, "Thermals").status,
        HealthGrade::Critical
    );
    assert_eq!(
        find_factor(&health, "System Stability").status,
        HealthGrade::Critical
    );
    assert!(
        health.warnings.len() >= 4,
        "expected warnings for CPU, Memory, Thermals, and Stability, got {:?}",
        health.warnings
    );
}

#[test]
fn unavailable_thermal_sensor_grants_full_neutral_credit() {
    let mut snap = base_healthy_snapshot();
    snap.cpu_temp_celsius = None;

    let health = snap.health_score(0);
    let thermal = find_factor(&health, "Thermals");

    assert_eq!(thermal.score, 15);
    assert_eq!(thermal.max_score, 15);
    assert_eq!(thermal.status, HealthGrade::Healthy);
    assert_eq!(thermal.detail, "Sensor unavailable");
}

#[test]
fn virtual_disks_do_not_trigger_disk_exhaustion() {
    let mut snap = base_healthy_snapshot();
    snap.disks.push(DiskStats {
        name: "tmpfs".to_string(),
        mount_point: PathBuf::from("/run/user/1000"),
        total_bytes: 2 * GIB,
        available_bytes: 64 * 1024 * 1024, // 96.9% used, < 30 GiB free
        read_bytes_per_sec: 0.0,
        write_bytes_per_sec: 0.0,
    });
    snap.disks.push(DiskStats {
        name: "/dev/loop0".to_string(),
        mount_point: PathBuf::from("/snap/core/1"),
        total_bytes: 512 * 1024 * 1024,
        available_bytes: 0,
        read_bytes_per_sec: 0.0,
        write_bytes_per_sec: 0.0,
    });

    let health = snap.health_score(0);
    assert_eq!(health.grade, HealthGrade::Healthy);
    assert!(health.score >= 85);
    assert!(health.warnings.is_empty());
}

#[test]
fn appimage_fuse_squashfs_and_iso_mounts_do_not_cap_health_score() {
    let mut snap = base_healthy_snapshot();
    snap.disks.push(DiskStats {
        name: "Cursor-0.45.AppImage".to_string(),
        mount_point: PathBuf::from("/tmp/.mount_CursorAbCdEf"),
        total_bytes: 256 * 1024 * 1024,
        available_bytes: 0, // 100% full AppImage FUSE mount
        read_bytes_per_sec: 0.0,
        write_bytes_per_sec: 0.0,
    });
    snap.disks.push(DiskStats {
        name: "fuse.squashfuse".to_string(),
        mount_point: PathBuf::from("/var/tmp/.mount_Broomie123456"),
        total_bytes: 128 * 1024 * 1024,
        available_bytes: 0,
        read_bytes_per_sec: 0.0,
        write_bytes_per_sec: 0.0,
    });
    snap.disks.push(DiskStats {
        name: "iso9660".to_string(),
        mount_point: PathBuf::from("/media/ubuntu-live"),
        total_bytes: 4 * GIB,
        available_bytes: 0,
        read_bytes_per_sec: 0.0,
        write_bytes_per_sec: 0.0,
    });

    let health = snap.health_score(0);
    assert_eq!(health.grade, HealthGrade::Healthy);
    assert!(
        health.score >= 85,
        "100%-full AppImage/FUSE/ISO virtual mounts must not cap health score: {:?}",
        health
    );
    assert!(
        health.warnings.is_empty(),
        "expected no disk exhaustion warnings for virtual mounts: {:?}",
        health.warnings
    );
}

#[test]
fn zero_total_and_non_finite_edge_cases_never_panic() {
    let snap = ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: f32::NAN,
        cpu_per_core: Vec::new(),
        load_avg: [f64::INFINITY, f64::NEG_INFINITY, f64::NAN],
        mem_total_bytes: 0,
        mem_used_bytes: 1024,
        mem_available_bytes: 0,
        swap_total_bytes: 0,
        swap_used_bytes: 512,
        net_rx_bytes_per_sec: f64::NAN,
        net_tx_bytes_per_sec: f64::INFINITY,
        net_total_rx_bytes: 0,
        net_total_tx_bytes: 0,
        disks: Vec::new(),
        top_processes: vec![TopProcessEntry {
            pid: 1,
            name: "init".to_string(),
            cpu_percent: f32::NAN,
            mem_bytes: 0,
            disk_write_bytes_per_sec: f64::NAN,
            energy_impact_score: None,
            ..Default::default()
        }],
        process_energy: Vec::new(),
        cpu_temp_celsius: Some(f32::NAN),
        gpu_temp_celsius: Some(f32::INFINITY),
        gpu_usage_percent: Some(f32::NEG_INFINITY),
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    };

    let health = snap.health_score(0);
    assert!(health.score <= 100);
    assert_eq!(health.factors.len(), 5);
    assert_eq!(
        find_factor(&health, "Thermals").detail,
        "Sensor unavailable"
    );

    let mut inf_temp_snap = snap.clone();
    inf_temp_snap.cpu_temp_celsius = Some(f32::INFINITY);
    inf_temp_snap.disks.push(DiskStats {
        name: "/dev/sda1".to_string(),
        mount_point: PathBuf::from("/"),
        total_bytes: 0,
        available_bytes: 100,
        read_bytes_per_sec: f64::INFINITY,
        write_bytes_per_sec: f64::NEG_INFINITY,
    });
    let health2 = inf_temp_snap.health_score(usize::MAX);
    assert!(health2.score <= 100);
    assert_eq!(find_factor(&health2, "System Stability").score, 0);
}

#[test]
fn serialization_roundtrip_preserves_health_score() {
    let snap = base_healthy_snapshot();
    let health = snap.health_score(1);

    let json = match serde_json::to_string(&health) {
        Ok(s) => s,
        Err(err) => panic!("failed to serialize SystemHealthScore: {err}"),
    };
    let decoded: SystemHealthScore = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(err) => panic!("failed to deserialize SystemHealthScore: {err}"),
    };

    assert_eq!(decoded, health);
}
