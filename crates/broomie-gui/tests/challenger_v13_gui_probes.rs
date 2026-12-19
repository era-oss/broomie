#![cfg(feature = "rune-ui")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{
    BatchUninstallItem, BrowserExtensionInfo, DiskTreeNode, DiskTreeScanExtras, FlatFileEntry,
    PersistenceAuditReport, PersistenceCategory, PersistenceEntry, PersistenceScope,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::monitor::{AgentNode, AgentRole, AgentState, AgentTreeSnapshot};
use broomie_core::platform::{BinaryTrustInfo, FileLockHolder, FileLockReport, TrustStatus};
use broomie_core::recovery::{
    MediaCategory, Recoverability, RecoveryCandidate, RecoveryTier, SnapshotEntry, ValidationLevel,
};
use broomie_core::{CoreBackend, CoreEvent, Language, MockCoreBackend, ScanSummary, ThemeKind};
use broomie_gui::app::tray_overlay::{
    ScreenCleanExitReason, ScreenCleanState, handle_screen_clean_key, poll_screen_clean,
};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{
    AgentsSubView, AppsSubView, DiskSubView, GuiAction, GuiConfirmAction, GuiListKind, GuiSection,
    GuiSidebarGroup, RecoverySubTab, SettingsTab,
};
use broomie_gui::{GuiAdapter, GuiHost, GuiState, new_headless_runtime, view_gui};
use chrono::Utc;
use rune::{Env, Key, KeyEvent, Mods, Runtime, Tx};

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
fn challenger_screen_clean_hold_and_double_esc_edge_cases() {
    // 1. Key repeat must NOT trigger double-Esc cancel.
    let mut sc = ScreenCleanState::default();
    sc.start(Language::En, ThemeKind::Adaptive);
    assert_eq!(sc.on_esc_press(1_000, false), None);
    assert_eq!(sc.on_esc_press(1_050, true), None); // repeat!
    assert!(sc.active);

    // 2. Release resets hold timer so two separate <1.2s holds outside double-Esc window stay locked.
    assert_eq!(sc.tick(0.8), None);
    sc.on_esc_release();
    assert_eq!(sc.esc_held_secs, 0.0);
    assert_eq!(sc.on_esc_press(1_800, false), None); // 800ms > 450ms window
    assert_eq!(sc.tick(0.8), None);
    assert!(sc.active);

    // 3. Double-Esc within 450ms cancels immediately.
    sc.on_esc_release();
    assert_eq!(sc.on_esc_press(3_000, false), None);
    assert_eq!(
        sc.on_esc_press(3_450, false),
        Some(ScreenCleanExitReason::Cancelled)
    );
    assert!(!sc.active);

    // 4. Non-finite / negative dt never corrupts remaining_secs or panics.
    let mut sc_nan = ScreenCleanState::default();
    sc_nan.start(Language::Vi, ThemeKind::Adaptive);
    assert_eq!(sc_nan.tick(f32::NAN), None);
    assert_eq!(sc_nan.tick(f32::INFINITY), None);
    assert_eq!(sc_nan.tick(-5.0), None);
    assert_eq!(sc_nan.remaining_secs, 15.0);

    // 5. handle_screen_clean_key & poll_screen_clean ignore inactive state and trap non-Esc keys when active.
    let mut tx = Tx::default();
    let non_esc = KeyEvent {
        key: Key::Text("a".into()),
        mods: Mods::default(),
    };
    assert!(!handle_screen_clean_key(&mut sc, &non_esc, &mut tx));
    assert!(!poll_screen_clean(&mut sc, 0.1, &mut tx));
    assert!(handle_screen_clean_key(&mut sc_nan, &non_esc, &mut tx));
    assert!(sc_nan.active);
}

#[test]
fn challenger_gui_pagination_over_250_items_across_all_7_views() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    // 1. Cleaner (> 250 items)
    let clean_items: Vec<CleanItem> = (0..265)
        .map(|i| CleanItem {
            id: format!("cln-{i:03}"),
            cleaner_id: "logs".into(),
            label: format!("Cleaner Item #{i:03}"),
            allowed_root: Some(PathBuf::from("/tmp")),
            path: PathBuf::from(format!("/tmp/cln-{i:03}.log")),
            size_bytes: 100_000 - (i as u64),
            file_count: 1,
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
    state.section = GuiSection::Cleaner;
    state.scan_summary = Some(ScanSummary {
        profile: broomie_core::ScanProfile::Quick,
        items: clean_items,
        total_bytes: 300_000,
        selected_bytes: 0,
        duration_ms: 5,
    });
    state.rebuild_cleaner_cache();
    state.list_pages.insert(GuiListKind::Cleaner, 10); // 25/page -> page 10 has #250..264
    let mut rt = new_headless_runtime(state.clone(), (1280.0, 900.0));
    rt.frame(0.0);
    assert!(
        rt.elements().iter().any(|el| {
            el.text
                .as_deref()
                .is_some_and(|t| t.contains("Cleaner Item #260") || t.contains("cln-260"))
        }),
        "Cleaner page 10 must render item #260 without truncation"
    );

    // 2. Agents (> 250 items)
    state.section = GuiSection::Agents;
    state.agents_subview = AgentsSubView::LiveTree;
    let roots: Vec<AgentNode> = (0..265)
        .map(|i| AgentNode {
            pid: 10_000 + i,
            ppid: Some(1),
            pgid: Some(10_000),
            harness_id: "codex".into(),
            name: format!("agent-worker-{i:03}"),
            role: AgentRole::Helper,
            state: AgentState::Active,
            reason: "running".into(),
            cwd: None,
            git_branch: None,
            is_git_worktree: false,
            listening_ports: Vec::new(),
            cpu_percent: 1.0,
            memory_bytes: 64 * 1024 * 1024,
            age_secs: 60,
            start_time_secs: 100,
            children: Vec::new(),
        })
        .collect();
    state.apply_event(CoreEvent::AgentTick(AgentTreeSnapshot {
        captured_at: Utc::now(),
        roots,
        total_agents: 265,
        active_count: 265,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: Vec::new(),
    }));
    state.list_pages.insert(GuiListKind::Agents, 5);
    let mut rt_ag = new_headless_runtime(state.clone(), (1280.0, 900.0));
    rt_ag.frame(0.0);
    assert!(
        rt_ag.elements().iter().any(|el| el
            .text
            .as_deref()
            .is_some_and(|t| t.contains("agent-worker-260"))),
        "Agents page 5 must render item #260 without truncation"
    );

    // 3. Recovery Snapshots (> 250 items)
    state.section = GuiSection::Recovery;
    state.recovery.sub_tab = RecoverySubTab::Snapshots;
    state.recovery.selected_snapshot_id = Some("snap-265".into());
    state.recovery.snapshot_entries = (0..265)
        .map(|i| SnapshotEntry {
            name: format!("snap-265-{i:03}.dat"),
            rel_path: PathBuf::from(format!("snap-265-{i:03}.dat")),
            is_dir: false,
            size_bytes: 512,
            modified_at: None,
        })
        .collect();
    state.list_pages.insert(GuiListKind::RecoverySnapshots, 5);
    let mut rt_sn = new_headless_runtime(state.clone(), (1280.0, 900.0));
    rt_sn.frame(0.0);
    assert!(
        rt_sn.elements().iter().any(|el| el
            .text
            .as_deref()
            .is_some_and(|t| t.contains("snap-265-260.dat"))),
        "Snapshots page 5 must render item #260"
    );

    // 4. Recovery DeepScan (> 250 items)
    state.recovery.sub_tab = RecoverySubTab::DeepScan;
    state.recovery.view_mode = broomie_gui::state::RecoveryViewMode::TypeList;
    state.recovery.candidates = (0..265u64)
        .map(|i| RecoveryCandidate {
            id: i + 1,
            tier: RecoveryTier::RawCarving,
            kind: "PNG".into(),
            category: MediaCategory::Image,
            extension: "png".into(),
            offset: i * 4096,
            extents: Vec::new(),
            size_bytes: 4096,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            original_name: Some(format!("deep-img-{i:03}.png")),
            virtual_path: None,
            timestamps: Default::default(),
            resident_data: None,
        })
        .collect();
    state.list_pages.insert(GuiListKind::RecoveryDeepScan, 5);
    let mut rt_ds = new_headless_runtime(state.clone(), (1280.0, 900.0));
    rt_ds.frame(0.0);
    assert!(
        rt_ds.elements().iter().any(|el| el
            .text
            .as_deref()
            .is_some_and(|t| t.contains("deep-img-260.png"))),
        "DeepScan page 5 must render item #260"
    );

    // 5. Apps Extensions (> 250 items; page size 25 -> page 10 has #250..264)
    state.section = GuiSection::AppsStartup;
    state.apps_subview = AppsSubView::Extensions;
    state.browser_extensions = (0..265)
        .map(|i| BrowserExtensionInfo {
            browser: "Chromium".into(),
            profile: "Default".into(),
            id: format!("ext-id-{i:03}"),
            name: format!("BrowserExt #{i:03}"),
            version: "1.0".into(),
            description: None,
            enabled: Some(true),
            path: PathBuf::from(format!("/tmp/ext-{i:03}")),
            size_bytes: 1024,
            permissions: Vec::new(),
            host_permissions: Vec::new(),
            risk_flags: Vec::new(),
        })
        .collect();
    state.list_pages.insert(GuiListKind::AppsExtensions, 10);
    let mut rt_ex = new_headless_runtime(state.clone(), (1280.0, 900.0));
    rt_ex.frame(0.0);
    assert!(
        rt_ex.elements().iter().any(|el| el
            .text
            .as_deref()
            .is_some_and(|t| t.contains("BrowserExt #260"))),
        "Extensions page 10 must render item #260"
    );

    // 6. Apps Persistence (> 250 items; page size 25 -> page 10 has #250..264)
    state.apps_subview = AppsSubView::Persistence;
    let p_entries: Vec<PersistenceEntry> = (0..265)
        .map(|i| PersistenceEntry {
            id: format!("p-{i:03}"),
            name: format!("persist-unit-{i:03}"),
            category: PersistenceCategory::SystemdTimer,
            scope: PersistenceScope::User,
            enabled: true,
            definition_path: Some(PathBuf::from(format!("/tmp/u-{i:03}.service"))),
            executable_path: Some(PathBuf::from(format!("/usr/bin/u-{i:03}"))),
            command_line: None,
            trust: BinaryTrustInfo {
                status: TrustStatus::Unsigned,
                detail: "test".into(),
                authority: None,
                publisher: None,
                sha256: None,
            },
            risk_notes: Vec::new(),
        })
        .collect();
    state.apply_event(CoreEvent::PersistenceAuditReady(Box::new(
        PersistenceAuditReport {
            total_count: 265,
            verified_os_count: 0,
            verified_third_party_count: 0,
            unsigned_count: 265,
            invalid_sig_count: 0,
            missing_binary_count: 0,
            entries: p_entries,
        },
    )));
    state.list_pages.insert(GuiListKind::AppsPersistence, 10);
    let mut rt_pe = new_headless_runtime(state.clone(), (1280.0, 900.0));
    rt_pe.frame(0.0);
    assert!(
        rt_pe.elements().iter().any(|el| el
            .text
            .as_deref()
            .is_some_and(|t| t.contains("persist-unit-260"))),
        "Persistence page 10 must render item #260"
    );

    // 7. Disk (> 250 children & flat files)
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    let children: Vec<DiskTreeNode> = (0..265)
        .map(|i| DiskTreeNode {
            name: format!("disk-child-{i:03}"),
            path: PathBuf::from(format!("/tmp/root/disk-child-{i:03}")),
            size_bytes: 100_000 - (i as u64),
            apparent_bytes: 100_000 - (i as u64),
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: None,
            children: Vec::new(),
        })
        .collect();
    let root_node = DiskTreeNode {
        name: "root".into(),
        path: PathBuf::from("/tmp/root"),
        size_bytes: 30_000_000,
        apparent_bytes: 30_000_000,
        file_count: 265,
        dir_count: 0,
        is_dir: true,
        modified_at: None,
        children,
    };
    let flat_files: Vec<FlatFileEntry> = (0..265)
        .map(|i| FlatFileEntry {
            name: format!("flat-{i:03}.bin"),
            path: PathBuf::from(format!("/tmp/root/flat-{i:03}.bin")),
            size_bytes: 100_000 - (i as u64),
            apparent_bytes: 100_000 - (i as u64),
            extension: "bin".into(),
            category: broomie_core::analyzer::FileVisualCategory::Other,
            modified_at: None,
        })
        .collect();
    let extras = DiskTreeScanExtras {
        precompacted_allocated_flat: flat_files,
        ..Default::default()
    };
    state.disk_tree = Some(std::sync::Arc::new(root_node));
    state.disk_tree_extras = Some(std::sync::Arc::new(extras));
    state.disk_root = PathBuf::from("/tmp/root");
    state.list_pages.insert(GuiListKind::DiskChildren, 5);
    let mut rt_dk = new_headless_runtime(state.clone(), (1280.0, 900.0));
    rt_dk.frame(0.0);
    assert!(
        rt_dk.elements().iter().any(|el| el
            .text
            .as_deref()
            .is_some_and(|t| t.contains("disk-child-260"))),
        "DiskChildren page 5 must render item #260"
    );

    // Also test page navigation action GuiAction::SetListPage
    rt_dk.update(|s: &mut GuiState, tx: &mut Tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetListPage {
                kind: GuiListKind::DiskChildren,
                page: 0,
            },
        );
    });
    rt_dk.frame(0.0);
    assert!(
        rt_dk.elements().iter().any(|el| el
            .text
            .as_deref()
            .is_some_and(|t| t.contains("disk-child-000"))),
        "SetListPage(0) must navigate back to first page"
    );
}

#[test]
fn challenger_gui_confirm_modal_gating_on_all_v13_destructive_flows() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    // 1. Quarantine Restore & Purge
    let mut rt = new_headless_runtime(state.clone(), (1280.0, 900.0));
    rt.update(|s: &mut GuiState, tx: &mut Tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RequestRestoreQuarantinedFile {
                entry_id: "q-1".into(),
                original_path: PathBuf::from("/tmp/sus.sh"),
                dest_override: None,
                size_bytes: 1024,
                dry_run: false,
            },
        );
    });
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::RestoreQuarantinedFile { .. })
    ));

    rt.update(|s: &mut GuiState, tx: &mut Tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalCancel);
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RequestPurgeQuarantinedFile {
                entry_id: "q-1".into(),
                size_bytes: 1024,
            },
        );
    });
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::PurgeQuarantinedFile { .. })
    ));
    assert!(rt.state.confirm_modal.as_ref().unwrap().requires_checkbox);

    // 2. Wipe Free Space
    rt.update(|s: &mut GuiState, tx: &mut Tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalCancel);
        GuiHost::dispatch_action(s, tx, GuiAction::RequestWipeFreeSpace { dry_run: false });
    });
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::WipeFreeSpace { .. })
    ));
    assert!(rt.state.confirm_modal.as_ref().unwrap().requires_checkbox);

    // 3. App Sleep
    rt.update(|s: &mut GuiState, tx: &mut Tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalCancel);
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RequestSleepApp {
                app_id: "slack".into(),
                display_name: "Slack".into(),
                pids: vec![1234],
                unit_names: Vec::new(),
            },
        );
    });
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::SleepApp { .. })
    ));

    // 4. Batch Uninstall Queue
    rt.update(|s: &mut GuiState, tx: &mut Tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalCancel);
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::AddToBatchUninstallQueue(Box::new(BatchUninstallItem {
                app: broomie_core::analyzer::InstalledApp {
                    name: "Foo".into(),
                    identifier: "com.foo".into(),
                    version: None,
                    source: broomie_core::analyzer::AppSource::Flatpak,
                    install_path: None,
                    estimated_size_bytes: Some(1024),
                    installed_at: None,
                    icon_path: None,
                },
                silent_plan: None,
                uninstall_program: None,
                uninstall_args: Vec::new(),
                include_remnants: true,
                keep_personal_data: true,
            })),
        );
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RequestRunBatchSilentUninstall { dry_run: false },
        );
    });
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::BatchSilentUninstall { dry_run: false, .. })
    ));
    assert!(rt.state.confirm_modal.as_ref().unwrap().requires_checkbox);

    // 5. Winapp2 Import (`winapp2-apply-btn`) MUST gate mutating import behind ConfirmModal!
    state.ui_mode = broomie_gui::state::GuiUiMode::Power;
    state.section = GuiSection::Cleaner;
    state.winapp2_panel_open = true;
    state.winapp2_ini_draft = "[TestApp *]\nFileKey1=%LocalAppData%\\Test\\Cache|*.tmp".into();
    let mut rt_w2 = new_headless_runtime(state, (1280.0, 900.0));
    rt_w2.frame(0.0);
    let (bx, by) = rt_w2
        .find("winapp2-apply-btn")
        .expect("winapp2-apply-btn must render");
    rt_w2.pointer_down(bx, by);
    rt_w2.pointer_up(bx, by);
    rt_w2.frame(0.0);
    assert!(
        rt_w2.state.confirm_modal.is_some(),
        "Clicking Winapp2 Import (winapp2-apply-btn) must open ConfirmModal before mutating datasets"
    );
}

#[test]
fn challenger_gui_ia_invariants_and_auto_locksmith_empty_holders_guard() {
    assert_eq!(GuiSection::ALL.len(), 15);
    assert_eq!(SettingsTab::ALL.len(), 7);
    assert_eq!(GuiSidebarGroup::ALL.len(), 5);

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    for lang in [Language::En, Language::Vi] {
        let mut s = adapter.initial_state();
        s.config.lang = lang;
        s.settings_draft.lang = lang;
        for &sec in &GuiSection::ALL {
            s.section = sec;
            let mut rt = Runtime::new(s.clone(), view_gui, (1280.0, 900.0), Env::new(true, 1.0));
            rt.frame(0.0);
            assert_clean(&rt, &format!("{sec:?}-{lang:?}"), (1280.0, 900.0));
        }
    }

    // Empty holders report should NOT open a bogus "Locked by PID 0" modal.
    let mut s = adapter.initial_state();
    s.apply_event(CoreEvent::FileLocksDetectedForFailure {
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
    assert!(
        s.confirm_modal.is_none(),
        "Empty FileLockReport holders must not open a bogus 'Locked by PID 0' ConfirmModal"
    );

    // Non-empty holders report opens ConfirmModal with the real PID.
    s.apply_event(CoreEvent::FileLocksDetectedForFailure {
        failed_operation: "CleanItems".into(),
        target_paths: vec![PathBuf::from("/tmp/locked")],
        lock_report: Box::new(FileLockReport {
            target_paths: vec![PathBuf::from("/tmp/locked")],
            holders: vec![FileLockHolder {
                pid: 4242,
                process_name: "sqlite3".into(),
                exe: None,
                matched_path: PathBuf::from("/tmp/locked"),
                fd_or_handle: "fd:5".into(),
                access_mode: "write".into(),
                is_elevated_target: false,
            }],
            used_helper: false,
            partial_permission_warning: None,
            notes: Vec::new(),
        }),
    });
    let modal = s.confirm_modal.as_ref().expect("locksmith modal");
    assert!(modal.title.contains("4242"));
}
