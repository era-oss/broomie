#![cfg(feature = "rune-ui")]

use std::path::PathBuf;
use std::time::Instant;

use broomie_core::analyzer::{AppSource, HygieneScanReport, InstalledApp, LargeFileEntry};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::monitor::{DiskStats, ResourceSnapshot, TopProcessEntry};
use broomie_core::recovery::TrashItem;
use broomie_core::storage::AuditRecord;
use broomie_core::{MockCoreBackend, ScanProfile, ScanSummary};
use broomie_gui::state::{
    DiskSubView, GuiAction, GuiSection, GuiSidebarGroup, GuiUiMode, MonitorSubView, RadarSubView,
    RecoverySubTab,
};
use broomie_gui::{GuiHost, GuiState, new_headless_runtime};
use chrono::Utc;

fn build_5k_apps() -> Vec<InstalledApp> {
    (0..5_000)
        .map(|i| InstalledApp {
            name: format!("App_{i:04}"),
            identifier: format!("com.example.app{i:04}"),
            version: Some("1.0.0".to_string()),
            install_path: Some(PathBuf::from(format!("/Applications/App_{i:04}.app"))),
            estimated_size_bytes: Some(((5_000 - i) as u64) * 1024),
            installed_at: Some(Utc::now()),
            source: if i % 2 == 0 {
                AppSource::Flatpak
            } else {
                AppSource::Pacman
            },
            icon_path: None,
        })
        .collect()
}

fn build_5k_large_files() -> Vec<LargeFileEntry> {
    (0..5_000)
        .map(|i| LargeFileEntry {
            path: PathBuf::from(format!("/tmp/large/file_{i:04}.bin")),
            size_bytes: ((5_000 - i) as u64 + 60) * 1024 * 1024,
            allocated_bytes: ((5_000 - i) as u64 + 60) * 1024 * 1024,
            is_cloud_placeholder: false,
            cloud_provider: None,
            age_days: (i as u64 % 400) + 1,
            modified_at: Utc::now(),
        })
        .collect()
}

fn build_5k_snapshot() -> ResourceSnapshot {
    let top_processes = (0..5_000)
        .map(|i| TopProcessEntry {
            pid: (i + 100) as u32,
            name: format!("worker-{i:04}"),
            cpu_percent: (i % 100) as f32 * 0.25,
            mem_bytes: ((5_000 - i) as u64) * 4096,
            disk_write_bytes_per_sec: (i as f64) * 512.0,
            energy_impact_score: None,
            ..Default::default()
        })
        .collect();
    ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: 23.5,
        cpu_per_core: vec![20.0, 27.0],
        load_avg: [1.12, 0.9, 0.8],
        mem_used_bytes: 8 * 1024 * 1024 * 1024,
        mem_available_bytes: 8 * 1024 * 1024 * 1024,
        mem_total_bytes: 16 * 1024 * 1024 * 1024,
        swap_used_bytes: 0,
        swap_total_bytes: 0,
        disks: vec![DiskStats {
            name: "/dev/nvme0n1p2".to_string(),
            mount_point: PathBuf::from("/"),
            available_bytes: 210 * 1024 * 1024 * 1024,
            total_bytes: 512 * 1024 * 1024 * 1024,
            read_bytes_per_sec: 0.0,
            write_bytes_per_sec: 0.0,
        }],
        net_rx_bytes_per_sec: 1024.0,
        net_tx_bytes_per_sec: 512.0,
        net_total_rx_bytes: 0,
        net_total_tx_bytes: 0,
        cpu_temp_celsius: Some(52.4),
        gpu_temp_celsius: None,
        gpu_usage_percent: None,
        top_processes,
        process_energy: Vec::new(),
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    }
}

fn build_5k_audit_logs() -> Vec<AuditRecord> {
    let now = Utc::now();
    (0..5_000)
        .map(|i| AuditRecord {
            id: Some(i as i64 + 1),
            session_id: format!("sess-{}", i % 10),
            timestamp: now,
            cleaner_id: format!("cleaner.rule_{}", i % 25),
            path: format!("/tmp/cache/item_{i:04}.tmp"),
            size_bytes: ((i + 1) as u64) * 1024,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: if i % 20 == 0 {
                "Skipped".to_string()
            } else {
                "Trashed".to_string()
            },
            error_msg: None,
        })
        .collect()
}

fn build_5k_trash_items() -> Vec<TrashItem> {
    (0..5_000)
        .map(|i| TrashItem {
            id: format!("trash-{i:04}"),
            name: format!("old_file_{i:04}.log"),
            trash_path: PathBuf::from(format!("/tmp/trash/files/old_file_{i:04}.log")),
            metadata_path: None,
            original_path: Some(PathBuf::from(format!("/tmp/orig/old_file_{i:04}.log"))),
            deleted_at: Some(Utc::now()),
            size_bytes: ((5_000 - i) as u64) * 1024,
            is_dir: false,
            source_trash_dir: PathBuf::from("/tmp/trash"),
        })
        .collect()
}

fn build_5k_cleaner_items() -> ScanSummary {
    let items: Vec<CleanItem> = (0..5_000)
        .map(|i| CleanItem {
            id: format!("sys.cache.{i:04}"),
            cleaner_id: "system.cache".to_string(),
            label: format!("System Cache Entry #{i:04}"),
            path: PathBuf::from(format!("/tmp/sys_cache/entry_{i:04}")),
            allowed_root: Some(PathBuf::from("/tmp/sys_cache")),
            size_bytes: ((5_000 - i) as u64) * 2048,
            file_count: 3,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        })
        .collect();
    let total_bytes = items.iter().map(|i| i.size_bytes).sum();
    ScanSummary {
        profile: ScanProfile::Quick,
        duration_ms: 12,
        total_bytes,
        selected_bytes: 0,
        items,
    }
}

#[test]
fn perf_5000_row_table_cache_and_frame_budget_60fps() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);

    let t_cache_start = Instant::now();
    state.installed_apps = build_5k_apps();
    state.rebuild_apps_cache();

    state.large_min_size_mb = 50;
    state.large_files = build_5k_large_files();
    state.rebuild_large_files_cache();

    state.resources = Some(build_5k_snapshot());
    state.rebuild_process_cache();

    state.audit_logs = build_5k_audit_logs();
    state.rebuild_audit_cache();

    state.recovery.trash_items = build_5k_trash_items();
    state.recovery.rebuild_trash_cache(&state.search_query);

    state.scan_summary = Some(build_5k_cleaner_items());
    state.rebuild_cleaner_cache();
    let cache_rebuild_ms = t_cache_start.elapsed().as_secs_f64() * 1000.0;
    eprintln!("6x5000-row cache rebuild: {cache_rebuild_ms:.2} ms");
    assert_eq!(state.filtered_installed_apps_len(), 5_000);
    assert_eq!(state.filtered_large_files_with_bucket_len(), 5_000);
    assert_eq!(state.sorted_processes_len(), 5_000);
    assert_eq!(state.filtered_audit_logs_len(), 5_000);
    assert_eq!(state.recovery.filtered_trash_items_len(""), 5_000);
    assert_eq!(state.filtered_cleaner_items_len(), 5_000);

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));

    let scenarios: &[(&str, GuiSection)] = &[
        ("AppsStartup(5k)", GuiSection::AppsStartup),
        ("Disk::LargeOld(5k)", GuiSection::Disk),
        ("Monitor::Processes(5k)", GuiSection::Monitor),
        ("JunkRadar::AuditLogs(5k)", GuiSection::JunkRadar),
        ("Recovery::TrashUndo(5k)", GuiSection::Recovery),
        ("Cleaner(5k)", GuiSection::Cleaner),
    ];

    for (label, section) in scenarios {
        rt.update(|s, _tx| {
            s.section = *section;
            match section {
                GuiSection::Disk => s.disk_subview = DiskSubView::LargeOld,
                GuiSection::Monitor => s.monitor_subview = MonitorSubView::Processes,
                GuiSection::JunkRadar => s.radar_subview = RadarSubView::Audit,
                GuiSection::Recovery => s.recovery.sub_tab = RecoverySubTab::TrashUndo,
                _ => {}
            }
        });
        // Warm up initial mount / font glyph cache
        rt.frame(0.0);
        rt.frame(0.05);
        rt.settle_all();

        let t0 = Instant::now();
        rt.frame(0.016);
        let frame_ms = t0.elapsed().as_secs_f64() * 1000.0;
        eprintln!("{label} steady frame: {frame_ms:.2} ms");
        #[cfg(debug_assertions)]
        let budget_ms = 1500.0;
        #[cfg(not(debug_assertions))]
        let budget_ms = 16.6;
        assert!(
            frame_ms < budget_ms,
            "{label} steady frame exceeded {budget_ms:.1}ms budget: {frame_ms:.2}ms"
        );
    }
}

#[test]
fn tab_switch_without_dirty_data_is_sub_16ms_and_marks_cache_fresh() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    for sec in GuiSection::ALL {
        state.mark_section_loaded(sec);
    }
    state
        .ephemeral
        .sync_disk_local(&state.disk_root, 0, Vec::new());

    for sec in GuiSection::ALL {
        assert!(
            !state.section_needs_refresh(sec),
            "freshly loaded section {sec:?} must not require rescan on Navigate"
        );
    }

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    let targets = [
        GuiSection::Cleaner,
        GuiSection::DevCaches,
        GuiSection::Disk,
        GuiSection::Recovery,
        GuiSection::Monitor,
        GuiSection::Agents,
        GuiSection::JunkRadar,
        GuiSection::AppsStartup,
        GuiSection::Optimize,
        GuiSection::Settings,
        GuiSection::Logs,
        GuiSection::Dashboard,
    ];
    for target in targets {
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(target));
        });
        // First settle after section mount
        rt.frame(0.0);
        rt.settle_all();
        // Steady-state frame budget after tab switch
        let t0 = Instant::now();
        rt.frame(0.016);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        eprintln!("Tab switch {target:?} frame: {ms:.2} ms");
        #[cfg(debug_assertions)]
        let budget_ms = 1500.0;
        #[cfg(not(debug_assertions))]
        let budget_ms = 16.0;
        assert!(
            ms < budget_ms,
            "Tab switch {target:?} exceeded {budget_ms:.1}ms: {ms:.2}ms"
        );
    }
}

#[test]
fn ui_mode_standard_vs_power_and_five_group_ia_invariants() {
    assert_eq!(GuiSidebarGroup::ALL.len(), 5);
    assert_eq!(GuiSection::ALL.len(), 15);
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Cleaner),
        Some(GuiSidebarGroup::CleanStorage)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::DevCaches),
        Some(GuiSidebarGroup::CleanStorage)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Recovery),
        Some(GuiSidebarGroup::SafetyRecovery)
    );
    assert_ne!(
        GuiSidebarGroup::CleanStorage,
        GuiSidebarGroup::SafetyRecovery
    );

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.ui_mode = GuiUiMode::Standard;
    state.section = GuiSection::Settings;
    state.settings_tab = broomie_gui::SettingsTab::SmartCareRules;

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);
    assert!(rt.find("sidebar-ui-mode-toggle").is_some());
    for section in GuiSection::ALL {
        assert!(
            rt.find(section.nav_key()).is_some(),
            "missing section nav {}",
            section.nav_key()
        );
    }
    assert!(
        rt.find("settings-virustotal").is_none(),
        "VirusTotal must be hidden in Standard mode"
    );
    assert!(
        rt.find("settings-rules-linter-card").is_none(),
        "Rules linter must be hidden in Standard mode"
    );

    // Switch to Power mode via action
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetUiMode(GuiUiMode::Power));
    });
    rt.frame(0.0);
    rt.frame(0.05);
    assert!(
        rt.find("settings-virustotal").is_some(),
        "VirusTotal must appear in Power mode"
    );
    assert!(
        rt.find("settings-rules-linter-card").is_some(),
        "Rules linter must appear in Power mode"
    );

    // Check HygieneScanReport state wiring in Disk Duplicates & Hygiene
    rt.update(|s, _tx| {
        s.section = GuiSection::Disk;
        s.disk_subview = DiskSubView::Duplicates;
        s.hygiene = Some(HygieneScanReport {
            empty_dirs: vec![PathBuf::from("/tmp/empty-a")],
            broken_symlinks: vec![PathBuf::from("/tmp/broken-sym")],
        });
    });
    rt.frame(0.0);
    rt.frame(0.05);
    assert!(rt.find("disk-hygiene-scan-btn").is_some());
}
