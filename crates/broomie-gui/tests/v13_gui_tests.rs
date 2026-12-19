#![cfg(feature = "rune-ui")]
#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    BrowserExtensionInfo, DiskTreeNode, DiskTreeScanExtras, PersistenceEntry, PersistenceScope,
    PupFinding, PupFindingCategory, PupScanReport, PupSeverity, RemnantConfidence,
    UniversalUpgradeCandidate, UpgradeDecision, UpgradePlan, UpgradePlanItem, UpgradePolicy,
    UpgradeSemverBucket,
};
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, RiskLevel, WipeFreeSpaceOptions,
};
use broomie_core::monitor::{
    AggregatedAppGroup, AlertSeverity, DeepSensorsSnapshot, NetworkAnomalyAlert,
    NetworkAnomalyKind, NetworkTimelineBucket, NetworkTimelineReport, NpuTelemetry,
};
use broomie_core::platform::{BinaryTrustInfo, FileLockHolder, FileLockReport, TrustStatus};
use broomie_core::recovery::{
    MediaCategory, Recoverability, RecoveryCandidate, RecoveryTier, SnapshotEntry, ValidationLevel,
};
use broomie_core::storage::{AppSleepStateRecord, QuarantineEntryRecord};
use broomie_core::{CoreBackend, CoreEvent, Language, MockCoreBackend, ScanSummary};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{
    AppsSubView, CommandPaletteAction, CommandPaletteV13DeepLink, GuiAction, GuiConfirmAction,
    GuiListKind, GuiSection, GuiSidebarGroup, MonitorSubView, RecoverySubTab, SettingsTab,
};
use broomie_gui::{GuiAdapter, GuiHost, GuiState, view_gui};
use chrono::Utc;
use rune::{Env, Runtime};

fn assert_clean(rt: &Runtime<GuiState>, label: &str, viewport: (f32, f32)) {
    let report = audit_runtime_layout(rt, viewport);
    assert_eq!(report.toolbar_count, 1, "[{label}] toolbar_count");
    assert_eq!(report.empty_toolbars, 0, "[{label}] empty_toolbars");
    assert!(
        report.overflow_elements.is_empty(),
        "[{label}] overflows: {:#?}",
        report.overflow_elements
    );
    assert!(
        report.debug_leak_texts.is_empty(),
        "[{label}] debug leaks: {:#?}",
        report.debug_leak_texts
    );
}

#[test]
fn ia_invariants_preserved_14_sections_5_groups_7_settings_tabs_6_recovery_tabs() {
    assert_eq!(GuiSection::ALL.len(), 15);
    assert_eq!(GuiSidebarGroup::ALL.len(), 5);
    assert_eq!(SettingsTab::ALL.len(), 7);
    assert_eq!(RecoverySubTab::ALL.len(), 6);
    assert_ne!(
        GuiSidebarGroup::from_section(GuiSection::Cleaner),
        GuiSidebarGroup::from_section(GuiSection::Recovery)
    );
}

#[test]
fn all_7_settings_tabs_including_datasets_render_cleanly_en_and_vi() {
    let backend = MockCoreBackend::new();
    for lang in [Language::En, Language::Vi] {
        for &tab in &SettingsTab::ALL {
            let mut state = GuiState::new(backend.profile(), backend.config());
            state.section = GuiSection::Settings;
            state.settings_tab = tab;
            state.config.lang = lang;
            state.settings_draft.lang = lang;

            let mut rt = Runtime::new(state, view_gui, (1280.0, 900.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);
            assert_clean(&rt, &format!("settings-{tab:?}-{lang:?}"), (1280.0, 900.0));
            if tab == SettingsTab::Datasets {
                assert!(
                    rt.elements()
                        .iter()
                        .any(|el| el.key.as_deref() == Some("settings-datasets-card")),
                    "missing settings-datasets-card for {lang:?}"
                );
            }
        }
    }
}

#[test]
fn pagination_renders_beyond_old_truncation_caps() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    // 1. Browser extensions > 60 -> paginate page 2 displays item #60+
    state.section = GuiSection::AppsStartup;
    state.apps_subview = AppsSubView::Extensions;
    for i in 0..75 {
        state.browser_extensions.push(BrowserExtensionInfo {
            browser: "Chromium".into(),
            profile: "Default".into(),
            id: format!("ext-{i:03}"),
            name: format!("Extension #{i:03}"),
            version: "1.0.0".into(),
            description: None,
            enabled: Some(true),
            path: PathBuf::from(format!("/tmp/ext-{i}")),
            size_bytes: 1024,
            permissions: Vec::new(),
            host_permissions: Vec::new(),
            risk_flags: Vec::new(),
        });
    }
    state.list_pages.insert(GuiListKind::AppsExtensions, 2);
    let mut rt = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt.frame(0.0);
    assert!(rt.elements().iter().any(|el| {
        el.text
            .as_deref()
            .is_some_and(|t| t.contains("Extension #060"))
    }));

    // 2. Persistence entries > 80 -> paginate reaches item #85
    state.apps_subview = AppsSubView::Persistence;
    let mut entries = Vec::new();
    for i in 0..90 {
        entries.push(PersistenceEntry {
            id: format!("p-{i}"),
            name: format!("persist-unit-{i:03}"),
            category: broomie_core::analyzer::PersistenceCategory::SystemdTimer,
            scope: PersistenceScope::User,
            enabled: true,
            definition_path: Some(PathBuf::from(format!("/tmp/u-{i}.service"))),
            executable_path: Some(PathBuf::from(format!("/usr/bin/u-{i}"))),
            command_line: None,
            trust: BinaryTrustInfo {
                status: TrustStatus::Unsigned,
                detail: "test".into(),
                authority: None,
                publisher: None,
                sha256: None,
            },
            risk_notes: Vec::new(),
        });
    }
    state.apply_event(CoreEvent::PersistenceAuditReady(Box::new(
        broomie_core::analyzer::PersistenceAuditReport {
            total_count: 90,
            verified_os_count: 0,
            verified_third_party_count: 0,
            unsigned_count: 90,
            invalid_sig_count: 0,
            missing_binary_count: 0,
            entries,
        },
    )));
    state.list_pages.insert(GuiListKind::AppsPersistence, 3);
    let mut rt_p = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt_p.frame(0.0);
    assert!(rt_p.elements().iter().any(|el| {
        el.text
            .as_deref()
            .is_some_and(|t| t.contains("persist-unit-085"))
    }));

    // 3. Recovery Snapshots > 120 & DeepScan > 200 paginate cleanly
    state.section = GuiSection::Recovery;
    state.recovery.sub_tab = RecoverySubTab::Snapshots;
    state.recovery.selected_snapshot_id = Some("snap-1".into());
    for i in 0..135 {
        state.recovery.snapshot_entries.push(SnapshotEntry {
            name: format!("snap-file-{i:03}.txt"),
            rel_path: PathBuf::from(format!("snap-file-{i:03}.txt")),
            is_dir: false,
            size_bytes: 512,
            modified_at: None,
        });
    }
    state.list_pages.insert(GuiListKind::RecoverySnapshots, 2);
    let mut rt_s = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt_s.frame(0.0);
    assert!(rt_s.elements().iter().any(|el| {
        el.text
            .as_deref()
            .is_some_and(|t| t.contains("snap-file-125.txt"))
    }));

    state.recovery.sub_tab = RecoverySubTab::DeepScan;
    state.recovery.view_mode = broomie_gui::state::RecoveryViewMode::TypeList;
    for i in 0..220u64 {
        state.recovery.candidates.push(RecoveryCandidate {
            id: i + 1,
            tier: RecoveryTier::RawCarving,
            kind: "PDF".into(),
            category: MediaCategory::Document,
            extension: "pdf".into(),
            offset: i * 4096,
            extents: Vec::new(),
            size_bytes: 4096,
            validation: ValidationLevel::Heuristic,
            recoverability: Recoverability::High,
            original_name: Some(format!("carved-doc-{i:03}.pdf")),
            virtual_path: None,
            timestamps: Default::default(),
            resident_data: None,
        });
    }
    state.list_pages.insert(GuiListKind::RecoveryDeepScan, 4);
    let mut rt_d = Runtime::new(state, view_gui, (1280.0, 900.0), Env::new(true, 1.0));
    rt_d.frame(0.0);
    assert!(rt_d.elements().iter().any(|el| {
        el.text
            .as_deref()
            .is_some_and(|t| t.contains("carved-doc-205.pdf"))
    }));
}

#[test]
fn dry_run_diff_preview_and_auto_locksmith_modal_and_quarantine_vault() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    // 1. Dry-Run Diff Preview renders structured diff inside GuiConfirmModal
    let item = CleanItem {
        id: "c1".into(),
        cleaner_id: "browser_caches".into(),
        label: "Browser Cache".into(),
        allowed_root: Some(PathBuf::from("/tmp")),
        path: PathBuf::from("/tmp/browser-cache-test"),
        size_bytes: 8192,
        file_count: 4,
        category: CleanerCategory::Browser,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    state.confirm_modal = Some(broomie_gui::state::build_clean_items_confirm_modal(
        Language::En,
        vec![item.clone()],
        broomie_core::DeletionMode::DryRun,
        GuiConfirmAction::CleanItems {
            section: GuiSection::Cleaner,
            items: vec![item],
            mode: broomie_core::DeletionMode::DryRun,
        },
        state.profile.privilege,
    ));
    let mut rt = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt.frame(0.0);
    assert!(
        rt.elements()
            .iter()
            .any(|el| el.key.as_deref() == Some("confirm-dry-run-diff-preview"))
    );

    // 2. CoreEvent::FileLocksDetectedForFailure auto-opens Auto-Locksmith modal
    state.confirm_modal = None;
    state.apply_event(CoreEvent::FileLocksDetectedForFailure {
        failed_operation: "clean_items".into(),
        target_paths: vec![PathBuf::from("/tmp/locked.db")],
        lock_report: Box::new(FileLockReport {
            target_paths: vec![PathBuf::from("/tmp/locked.db")],
            holders: vec![FileLockHolder {
                pid: 9012,
                process_name: "sqlite-worker".into(),
                exe: None,
                matched_path: PathBuf::from("/tmp/locked.db"),
                fd_or_handle: "fd:7".into(),
                access_mode: "write".into(),
                is_elevated_target: false,
            }],
            used_helper: false,
            partial_permission_warning: None,
            notes: Vec::new(),
        }),
    });
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::CloseLocksAndRetry { .. })
    ));
    let mut rt_lock = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt_lock.frame(0.0);
    assert!(
        rt_lock
            .elements()
            .iter()
            .any(|el| el.key.as_deref() == Some("confirm-auto-locksmith-box"))
    );

    // 3. Quarantine Vault renders inside Recovery hub (strictly separate from Clean)
    state.confirm_modal = None;
    state.section = GuiSection::Recovery;
    state.recovery.sub_tab = RecoverySubTab::QuarantineVault;
    state.quarantine_entries.push(QuarantineEntryRecord {
        id: "q-1".into(),
        original_path: "/tmp/Downloads/sus.sh".into(),
        quarantine_path: "/tmp/.broomie/q-1.bqv".into(),
        blake3_hex: "0123456789abcdef0123456789abcdef".into(),
        size_bytes: 4096,
        unix_mode: 0o644,
        reason: "Matched suspicious script".into(),
        rule_id: "pup-sh".into(),
        severity: "high".into(),
        cipher_suite: "chacha20-poly1305".into(),
        nonce_hex: "deadbeef".into(),
        quarantined_at_ms: 1_700_000_000_000,
        restored_at_ms: None,
        status: "quarantined".into(),
    });
    let mut rt_q = Runtime::new(state, view_gui, (1280.0, 900.0), Env::new(true, 1.0));
    rt_q.frame(0.0);
    assert_clean(&rt_q, "recovery-quarantine-vault", (1280.0, 900.0));
    assert!(
        rt_q.elements()
            .iter()
            .any(|el| el.key.as_deref() == Some("recovery-quarantine-vault-card"))
    );
}

#[test]
fn monitor_npu_app_groups_net_tm_and_cleaner_explainer_render_en_and_vi() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);

    for lang in [Language::En, Language::Vi] {
        let mut state = adapter.initial_state();
        state.config.lang = lang;
        state.settings_draft.lang = lang;

        // Monitor Apps + NPU + Network Time Machine
        state.section = GuiSection::Monitor;
        state.monitor_subview = MonitorSubView::Processes;
        state.monitor_apps_view = true;
        state.aggregated_apps.push(AggregatedAppGroup {
            group_id: "flatpak:org.mozilla.firefox".into(),
            display_name: "Firefox".into(),
            source: broomie_core::platform::AppGroupSource::Flatpak,
            is_background_service: false,
            pids: vec![101, 102],
            process_count: 2,
            total_cpu_percent: 15.2,
            total_memory_bytes: 512 * 1024 * 1024,
            total_vram_bytes: 64 * 1024 * 1024,
            total_net_rx_bytes_per_sec: 4096,
            total_net_tx_bytes_per_sec: 1024,
        });
        state.app_sleep_states.push(AppSleepStateRecord {
            app_id: "app:slack".into(),
            display_name: "Slack".into(),
            platform: "linux".into(),
            state: "sleeping".into(),
            suspended_pids_json: "[201]".into(),
            disabled_units_json: "[]".into(),
            estimated_ram_bytes: 256 * 1024 * 1024,
            slept_at_ms: 1_700_000_000_000,
            woken_at_ms: None,
        });

        let mut rt = Runtime::new(
            state.clone(),
            view_gui,
            (1280.0, 900.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);
        assert_clean(&rt, &format!("monitor-apps-{lang:?}"), (1280.0, 900.0));
        assert!(
            rt.elements()
                .iter()
                .any(|el| el.key.as_deref() == Some("monitor-app-groups-card"))
        );

        // Hardware NPU telemetry (Power mode)
        state.ui_mode = broomie_gui::state::GuiUiMode::Power;
        state.monitor_subview = MonitorSubView::Hardware;
        state.deep_sensors = Some(DeepSensorsSnapshot {
            captured_at: Utc::now(),
            platform: "linux".into(),
            apple_silicon: None,
            linux_psi: None,
            gpus: Vec::new(),
            process_gpu_usage: Vec::new(),
            npu: Some(NpuTelemetry {
                available: true,
                vendor: Some("Intel".into()),
                model: Some("Intel AI Boost".into()),
                driver: Some("intel_vpu".into()),
                utilization_percent: Some(24.0),
                power_watts: Some(3.1),
                memory_used_bytes: Some(128 * 1024 * 1024),
                note: None,
            }),
            notes: Vec::new(),
            fans: Vec::new(),
            thermal_throttle: broomie_core::monitor::ThermalThrottleState::Unknown,
            fanless_hint: false,
        });
        state.hardware_subtab = broomie_gui::state::HardwareSubTab::GpuNpu;
        let mut rt_hw = Runtime::new(
            state.clone(),
            view_gui,
            (1280.0, 900.0),
            Env::new(true, 1.0),
        );
        rt_hw.frame(0.0);
        assert!(
            rt_hw
                .elements()
                .iter()
                .any(|el| el.key.as_deref() == Some("monitor-sensors-npu"))
        );

        // Network Time Machine + Anomalies
        state.monitor_subview = MonitorSubView::Network;
        state.network_subtab = broomie_gui::state::NetworkSubTab::TimeMachine;
        state.network_timeline = Some(Box::new(NetworkTimelineReport {
            generated_at: Utc::now(),
            since_hours: 24,
            bucket_secs: 60,
            total_rx_bytes: 1_000_000,
            total_tx_bytes: 250_000,
            buckets: vec![NetworkTimelineBucket {
                bucket_start: Utc::now(),
                bucket_secs: 60,
                rx_bytes: 1_000_000,
                tx_bytes: 250_000,
                total_bytes: 1_250_000,
                flow_count: 3,
            }],
            top_apps: Vec::new(),
            top_asns: Vec::new(),
            top_countries: Vec::new(),
            record_count: 3,
        }));
        state.network_anomalies.push(NetworkAnomalyAlert {
            id: "a1".into(),
            kind: NetworkAnomalyKind::NewLanDevice,
            severity: AlertSeverity::Info,
            detected_at: Utc::now(),
            title: "New LAN peer".into(),
            detail: "192.168.1.42".into(),
            suppressed_by_silent_mode: false,
            binary_path: None,
            remote_endpoint: None,
            ssid: None,
            bssid: None,
            mac_addr: None,
        });
        let mut rt_net = Runtime::new(
            state.clone(),
            view_gui,
            (1280.0, 900.0),
            Env::new(true, 1.0),
        );
        rt_net.frame(0.0);
        assert!(
            rt_net
                .elements()
                .iter()
                .any(|el| el.key.as_deref() == Some("monitor-net-tm-card"))
        );

        // Cleaner: inline explainer + undo bar
        state.section = GuiSection::Cleaner;
        state.scan_summary = Some(ScanSummary {
            profile: broomie_core::ScanProfile::Quick,
            items: vec![CleanItem {
                id: "item-1".into(),
                cleaner_id: "browser_caches".into(),
                label: "Firefox Cache".into(),
                allowed_root: Some(PathBuf::from("/tmp")),
                path: PathBuf::from("/tmp/ff-cache"),
                size_bytes: 4096,
                file_count: 2,
                category: CleanerCategory::Browser,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            }],
            total_bytes: 4096,
            selected_bytes: 4096,
            duration_ms: 5,
        });
        state.rebuild_cleaner_cache();
        let mut rt_cln_empty = Runtime::new(
            state.clone(),
            view_gui,
            (1280.0, 900.0),
            Env::new(true, 1.0),
        );
        rt_cln_empty.frame(0.0);
        // Empty undo state keeps cleaner-undo-bar hidden to avoid permanent dead chrome
        assert!(
            !rt_cln_empty
                .elements()
                .iter()
                .any(|el| el.key.as_deref() == Some("cleaner-undo-bar"))
        );
        assert!(
            rt_cln_empty
                .elements()
                .iter()
                .any(|el| el.key.as_deref() == Some("cleaner-item-explainer-0"))
        );
        // With 1 undo session present, cleaner-undo-bar appears visibly
        state.recovery.audit_undo_sessions = vec![broomie_core::recovery::AuditUndoSession {
            session_id: "sess-v13-undo".to_string(),
            cleaner_ids: vec!["browser_caches".to_string()],
            timestamp: chrono::Utc::now(),
            matched_items: Vec::new(),
            unmatched_paths: vec!["/tmp/ff-cache".to_string()],
            total_bytes: 4096,
        }];
        let mut rt_cln = Runtime::new(state, view_gui, (1280.0, 900.0), Env::new(true, 1.0));
        rt_cln.frame(0.0);
        assert!(
            rt_cln
                .elements()
                .iter()
                .any(|el| el.key.as_deref() == Some("cleaner-undo-bar"))
        );
        assert!(
            rt_cln
                .elements()
                .iter()
                .any(|el| el.key.as_deref() == Some("cleaner-item-explainer-0"))
        );
    }
}

#[test]
fn bcu_4tier_definite_and_command_palette_deep_links_work() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    assert!(RemnantConfidence::Low < RemnantConfidence::Medium);
    assert!(RemnantConfidence::Medium < RemnantConfidence::High);
    assert!(RemnantConfidence::High < RemnantConfidence::Definite);

    // Command palette navigation to SettingsDatasets + WipeFreeSpace SSD warning modal
    let mut rt = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt.frame(0.0);
    rt.update(|s: &mut GuiState, tx: &mut rune::Tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::ExecutePaletteAction(CommandPaletteAction::NavigateV13SubView(
                CommandPaletteV13DeepLink::SettingsDatasets,
            )),
        );
    });
    assert_eq!(rt.state.section, GuiSection::Settings);
    assert_eq!(rt.state.settings_tab, SettingsTab::Datasets);

    state.confirm_modal = Some(broomie_gui::state::build_wipe_free_space_confirm_modal(
        Language::En,
        WipeFreeSpaceOptions {
            target_dir: PathBuf::from("/tmp"),
            max_bytes: Some(1024 * 1024),
            dry_run: true,
            ..Default::default()
        },
    ));
    let mut rt_wipe = Runtime::new(state, view_gui, (1280.0, 900.0), Env::new(true, 1.0));
    rt_wipe.frame(0.0);
    assert!(
        rt_wipe
            .elements()
            .iter()
            .any(|el| el.key.as_deref() == Some("confirm-wipe-free-ssd-warning"))
    );

    let backend2 = MockCoreBackend::new();
    let mut s2 = GuiState::new(backend2.profile(), backend2.config());
    s2.apply_event(CoreEvent::UniversalUpgradePlanReady(Box::new(
        UpgradePlan {
            generated_at: Utc::now(),
            policy: UpgradePolicy::default(),
            checked_managers: vec!["brew".into()],
            items: vec![UpgradePlanItem {
                candidate: UniversalUpgradeCandidate {
                    manager: "brew".into(),
                    name: "fd".into(),
                    current_version: "10.0.0".into(),
                    latest_version: "10.1.0".into(),
                    update_command: "brew upgrade fd".into(),
                    argv: vec!["brew".into(), "upgrade".into(), "fd".into()],
                    released_at: None,
                    release_notes_url: None,
                    release_notes: None,
                    requires_elevation: false,
                    semver_bucket: UpgradeSemverBucket::Minor,
                },
                decision: UpgradeDecision::Ready,
            }],
            ready_count: 1,
            skipped_pinned_count: 0,
            skipped_cooldown_count: 0,
            skipped_version_count: 0,
            manual_only_count: 0,
        },
    )));
    s2.section = GuiSection::AppsStartup;
    s2.apps_subview = AppsSubView::Outdated;
    let mut rt_out = Runtime::new(s2, view_gui, (1280.0, 900.0), Env::new(true, 1.0));
    rt_out.frame(0.0);
    assert!(
        rt_out
            .elements()
            .iter()
            .any(|el| el.key.as_deref() == Some("upgrade-semver-buckets-row"))
    );
}

#[test]
fn gate2_winapp2_confirm_empty_locksmith_guard_and_no_truncation_pagination() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    // 1. RequestImportWinapp2Ini opens GuiConfirmModal before mutating datasets.
    let mut rt = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt.update(|s: &mut GuiState, tx: &mut rune::Tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RequestImportWinapp2Ini {
                source_label: "winapp2.ini".into(),
                ini_content: "[Demo *]\nFileKey1=%LocalAppData%\\Temp|*.*".into(),
                expected_sha256: None,
            },
        );
    });
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::ImportWinapp2Ini { source_label, .. }) if source_label == "winapp2.ini"
    ));

    // 2. Empty holders FileLocksDetectedForFailure must NOT open confirm_modal and pushes Warn toast.
    state.apply_event(CoreEvent::FileLocksDetectedForFailure {
        failed_operation: "CleanItems".into(),
        target_paths: vec![PathBuf::from("/tmp/locked")],
        lock_report: Box::new(FileLockReport {
            target_paths: vec![PathBuf::from("/tmp/locked")],
            holders: Vec::new(),
            used_helper: false,
            partial_permission_warning: None,
            notes: Vec::new(),
        }),
    });
    assert!(state.confirm_modal.is_none());
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == broomie_gui::state::GuiToastLevel::Warn)
    );

    // 3. PUP scan findings > 25 paginate cleanly across page 0 & page 1 without .take(25) cap.
    state.section = GuiSection::Cleaner;
    state.cleaner_subview = broomie_gui::state::CleanerSubView::PrivacyHygiene;
    let findings = (0..40)
        .map(|i| PupFinding {
            id: format!("pup-{i}"),
            path: PathBuf::from(format!("/tmp/sus/pup-finding-item-{i:02}.sh")),
            rule_id: "pup-test".into(),
            name: format!("Test PUP {i}"),
            severity: PupSeverity::High,
            category: PupFindingCategory::KnownPupArtifact,
            reason: "test finding".into(),
            sha256: None,
            recommended_action: "Quarantine".into(),
        })
        .collect();
    state.pup_scan_report = Some(Box::new(PupScanReport {
        scanned_hotspots: vec![PathBuf::from("/tmp/sus")],
        scanned_files: 100,
        scanned_extensions: 0,
        findings,
        rules_loaded: 10,
        cancelled: false,
    }));
    state.list_pages.insert(GuiListKind::CleanerPupFindings, 1);
    let mut rt_pup = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );
    rt_pup.frame(0.0);
    assert!(rt_pup.elements().iter().any(|el| {
        el.text
            .as_deref()
            .is_some_and(|t| t.contains("pup-finding-item-35.sh"))
    }));

    // 4. Disk unreadable_paths > 200 paginate cleanly inside drawer without .take(200) cap.
    state.section = GuiSection::Disk;
    state.disk_unreadable_drawer_open = true;
    state.disk_tree = Some(std::sync::Arc::new(DiskTreeNode {
        name: "home".into(),
        path: PathBuf::from("/tmp"),
        size_bytes: 4096,
        apparent_bytes: 4096,
        file_count: 1,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: Vec::new(),
    }));
    let extras = DiskTreeScanExtras {
        permission_denied_count: 230,
        unreadable_paths: (0..230)
            .map(|i| PathBuf::from(format!("/tmp/unreadable-dir-{i:03}")))
            .collect(),
        ..Default::default()
    };
    state.disk_tree_extras = Some(std::sync::Arc::new(extras));
    state.list_pages.insert(GuiListKind::DiskUnreadablePaths, 1);
    let mut rt_disk = Runtime::new(state, view_gui, (1280.0, 900.0), Env::new(true, 1.0));
    rt_disk.frame(0.0);
    assert!(rt_disk.elements().iter().any(|el| {
        el.text
            .as_deref()
            .is_some_and(|t| t.contains("unreadable-dir-225"))
    }));
}
