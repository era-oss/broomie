use broomie_monitor::{
    ResourceMonitor, ResourceRefreshStats, ResourceSampleCadence, ResourceSnapshot,
};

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

#[test]
fn resource_monitor_throttles_heavy_probes_and_supports_deterministic_force_refresh() {
    let cadence = ResourceSampleCadence {
        disk_refresh_ticks: 5,
        component_refresh_ticks: 3,
        gpu_refresh_ticks: 4,
        wakeup_refresh_ticks: 2,
    };
    let mut monitor = ResourceMonitor::new_with_options(cadence, false)
        .expect("ResourceMonitor::new_with_options");
    assert_eq!(monitor.cadence(), cadence);
    assert_eq!(monitor.refresh_stats(), ResourceRefreshStats::default());

    // Tick 0: initial sample refreshes every subsystem once while keeping live CPU/RAM.
    let s0 = monitor.sample();
    assert!(!s0.disks.is_empty());
    assert_eq!(
        monitor.refresh_stats(),
        ResourceRefreshStats {
            sample_count: 1,
            disk_refreshes: 1,
            component_refreshes: 1,
            gpu_refreshes: 1,
            wakeup_refreshes: 1,
        }
    );

    // Tick 1: none of the slow/heavy probes re-run; cached disks stay populated.
    let s1 = monitor.sample();
    assert_eq!(s1.disks.len(), s0.disks.len());
    assert_eq!(
        monitor.refresh_stats(),
        ResourceRefreshStats {
            sample_count: 2,
            disk_refreshes: 1,
            component_refreshes: 1,
            gpu_refreshes: 1,
            wakeup_refreshes: 1,
        }
    );

    // Tick 2: wakeup refreshes (interval 2).
    let _ = monitor.sample();
    assert_eq!(
        monitor.refresh_stats(),
        ResourceRefreshStats {
            sample_count: 3,
            disk_refreshes: 1,
            component_refreshes: 1,
            gpu_refreshes: 1,
            wakeup_refreshes: 2,
        }
    );

    // Tick 3: component refreshes (interval 3).
    let _ = monitor.sample();
    assert_eq!(
        monitor.refresh_stats(),
        ResourceRefreshStats {
            sample_count: 4,
            disk_refreshes: 1,
            component_refreshes: 2,
            gpu_refreshes: 1,
            wakeup_refreshes: 2,
        }
    );

    // Tick 4: gpu (interval 4) + wakeup (interval 2) refresh.
    let _ = monitor.sample();
    assert_eq!(
        monitor.refresh_stats(),
        ResourceRefreshStats {
            sample_count: 5,
            disk_refreshes: 1,
            component_refreshes: 2,
            gpu_refreshes: 2,
            wakeup_refreshes: 3,
        }
    );

    // Tick 5: disk refreshes (interval 5).
    let _ = monitor.sample();
    assert_eq!(
        monitor.refresh_stats(),
        ResourceRefreshStats {
            sample_count: 6,
            disk_refreshes: 2,
            component_refreshes: 2,
            gpu_refreshes: 2,
            wakeup_refreshes: 3,
        }
    );

    // Explicit `force_refresh()` forces all probes immediately regardless of tick 6.
    let _ = monitor.force_refresh();
    assert_eq!(
        monitor.refresh_stats(),
        ResourceRefreshStats {
            sample_count: 7,
            disk_refreshes: 3,
            component_refreshes: 3,
            gpu_refreshes: 3,
            wakeup_refreshes: 4,
        }
    );

    // Zero intervals normalize safely to 1 (every tick).
    monitor.set_cadence(ResourceSampleCadence {
        disk_refresh_ticks: 0,
        component_refresh_ticks: 0,
        gpu_refresh_ticks: 0,
        wakeup_refresh_ticks: 0,
    });
    assert_eq!(monitor.cadence(), ResourceSampleCadence::every_tick());
}
