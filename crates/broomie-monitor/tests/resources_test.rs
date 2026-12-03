use broomie_monitor::{ResourceMonitor, ResourceSnapshot};

#[test]
fn resource_monitor_samples_valid_telemetry_on_first_call() {
    let mut monitor = ResourceMonitor::new().expect("ResourceMonitor::new should succeed");
    let snap = monitor.sample();

    assert!(
        !snap.cpu_per_core.is_empty(),
        "expected at least one CPU core"
    );
    assert!(snap.cpu_total_percent.is_finite());
    assert!(snap.cpu_total_percent >= 0.0);
    assert!(snap.mem_total_bytes > 0);
    assert!(snap.mem_used_bytes <= snap.mem_total_bytes);
    assert!(!snap.disks.is_empty(), "expected at least one mounted disk");
    assert!(
        snap.top_processes.len() <= 10,
        "top_processes should be bounded"
    );

    if let Some(temp) = snap.cpu_temp_celsius {
        assert!(temp.is_finite());
        assert!(temp > -50.0 && temp < 200.0);
    }

    let json = serde_json::to_string(&snap).expect("serialize ResourceSnapshot");
    let decoded: ResourceSnapshot =
        serde_json::from_str(&json).expect("deserialize ResourceSnapshot");
    assert_eq!(decoded.mem_total_bytes, snap.mem_total_bytes);
    assert_eq!(decoded.cpu_per_core.len(), snap.cpu_per_core.len());

    // Repeated ticks reuse cached GPU/NVML handles cleanly without errors.
    let snap2 = monitor.sample();
    assert_eq!(snap2.mem_total_bytes, snap.mem_total_bytes);
    assert_eq!(snap2.cpu_per_core.len(), snap.cpu_per_core.len());
}
