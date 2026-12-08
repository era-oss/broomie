#![cfg(feature = "rune-ui")]

use std::collections::BTreeSet;
use std::path::PathBuf;

use broomie_core::analyzer::{DuplicateReport, HygieneScanReport};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::storage::StorageDb;
use broomie_core::{
    BroomieConfig, CoreBackend, CoreCommand, CoreEvent, DeletionMode, MockCoreBackend,
    RealCoreBackend, ScanProfile, ScanSummary, UpdateCheckResult,
};
use broomie_gui::state::{
    AppsSubView, CleanerSubView, CommandPaletteAction, CommandPaletteDeepLink, DevCachesSubView,
    DiskSubView, GuiAction, GuiHub, GuiSection, GuiUiMode, MonitorSubView, RecoverySubTab,
    SettingsTab,
};
use broomie_gui::{GuiHost, GuiState, new_headless_runtime};
use chrono::Utc;
use rune::Runtime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn dispatch_sync(rt: &mut Runtime<GuiState>, action: GuiAction) {
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, action);
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
}

fn collect_texts(rt: &Runtime<GuiState>) -> Vec<String> {
    let mut out = Vec::new();
    for el in rt.elements() {
        if let Some(t) = &el.text {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        if let Some(l) = &el.label {
            let trimmed = l.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

#[test]
fn six_hub_ia_separation_update_routing_and_standard_power_toggle() {
    // 1. Exactly 6 Hubs; Clean and Recovery are strictly separate; 12 Sections without Update.
    assert_eq!(GuiHub::ALL.len(), 6);
    assert_eq!(GuiSection::ALL.len(), 12);
    assert_ne!(GuiHub::Clean, GuiHub::Recovery);
    assert_eq!(
        GuiHub::from_section(GuiSection::Cleaner),
        Some(GuiHub::Clean)
    );
    assert_eq!(
        GuiHub::from_section(GuiSection::DevCaches),
        Some(GuiHub::Clean)
    );
    assert_eq!(
        GuiHub::from_section(GuiSection::Recovery),
        Some(GuiHub::Recovery)
    );
    assert_eq!(
        GuiHub::from_section(GuiSection::Settings),
        Some(GuiHub::System)
    );
    assert_eq!(GuiHub::from_section(GuiSection::Logs), None);

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.update_check = Some(UpdateCheckResult {
        current_version: "0.9.0".to_string(),
        latest_version: "0.10.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.10.0".to_string(),
        asset_name: Some("broomie-linux.tar.gz".to_string()),
        asset_url: None,
        sha256_url: None,
        notes_excerpt: Some("Release notes".to_string()),
        checked_at: Some(Utc::now()),
        from_cache: false,
        next_check_at: None,
        assets: Vec::new(),
        ..Default::default()
    });
    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.settle_all();

    // 2. Clean hub renders subbar with Cleaner & DevCaches, never Recovery.
    dispatch_sync(&mut rt, GuiAction::Navigate(GuiSection::Cleaner));
    assert!(rt.find("hub-section-tabs").is_some());
    assert!(rt.find("view-recovery").is_none());

    // Recovery hub renders cleanly without Clean subbar or Clean controls.
    dispatch_sync(&mut rt, GuiAction::Navigate(GuiSection::Recovery));
    assert!(rt.find("hub-section-tabs").is_none());
    assert!(rt.find("view-cleaner").is_none());

    // 3. Update banner appears outside UpdatesAbout and routes directly to SettingsTab::UpdatesAbout.
    dispatch_sync(&mut rt, GuiAction::Navigate(GuiSection::Dashboard));
    assert!(rt.find("update-available-banner").is_some());
    let (bx, by) = rt
        .find("update-banner-open-btn")
        .expect("update-banner-open-btn");
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    rt.frame(0.0);
    rt.settle_all();
    assert_eq!(rt.state.section, GuiSection::Settings);
    assert_eq!(rt.state.settings_tab, SettingsTab::UpdatesAbout);
    // Banner hides once user is on SettingsTab::UpdatesAbout.
    assert!(rt.find("update-available-banner").is_none());

    // 4. Standard / Power toggle works via action and sidebar pills cleanly.
    assert_eq!(rt.state.ui_mode, GuiUiMode::Standard);
    dispatch_sync(
        &mut rt,
        GuiAction::SetSettingsTab(SettingsTab::SmartCareRules),
    );
    assert!(rt.find("settings-virustotal").is_none());
    let (px, py) = rt
        .find("sidebar-ui-mode-power")
        .expect("sidebar-ui-mode-power");
    rt.pointer_down(px, py);
    rt.pointer_up(px, py);
    rt.frame(0.0);
    rt.settle_all();
    assert_eq!(rt.state.ui_mode, GuiUiMode::Power);
    assert!(rt.find("settings-virustotal").is_some());

    dispatch_sync(
        &mut rt,
        GuiAction::ExecutePaletteAction(CommandPaletteAction::ToggleUiMode),
    );
    assert_eq!(rt.state.ui_mode, GuiUiMode::Standard);
    assert!(rt.find("settings-virustotal").is_none());
}

#[test]
fn command_palette_all_12_deep_links_route_to_exact_section_and_subview() {
    let backend = MockCoreBackend::new();
    let mut rt = new_headless_runtime(GuiState::from_backend(&backend), (1280.0, 820.0));
    rt.frame(0.0);
    rt.settle_all();

    let expected: &[(CommandPaletteDeepLink, &str, GuiSection)] = &[
        (
            CommandPaletteDeepLink::Orphans,
            "palette-row-nav:sub-orphans",
            GuiSection::AppsStartup,
        ),
        (
            CommandPaletteDeepLink::AiModels,
            "palette-row-nav:sub-ai-models",
            GuiSection::DevCaches,
        ),
        (
            CommandPaletteDeepLink::AgentStorage,
            "palette-row-nav:sub-agent-storage",
            GuiSection::DevCaches,
        ),
        (
            CommandPaletteDeepLink::GitHygiene,
            "palette-row-nav:sub-git-hygiene",
            GuiSection::DevCaches,
        ),
        (
            CommandPaletteDeepLink::CowVault,
            "palette-row-nav:sub-cow-vault",
            GuiSection::Recovery,
        ),
        (
            CommandPaletteDeepLink::BootProfile,
            "palette-row-nav:sub-boot-profile",
            GuiSection::Monitor,
        ),
        (
            CommandPaletteDeepLink::Permissions,
            "palette-row-nav:sub-permissions",
            GuiSection::Settings,
        ),
        (
            CommandPaletteDeepLink::UpdatesAbout,
            "palette-row-nav:sub-updates-about",
            GuiSection::Settings,
        ),
        (
            CommandPaletteDeepLink::Persistence,
            "palette-row-nav:sub-persistence",
            GuiSection::AppsStartup,
        ),
        (
            CommandPaletteDeepLink::Secrets,
            "palette-row-nav:sub-secrets",
            GuiSection::Cleaner,
        ),
        (
            CommandPaletteDeepLink::Duplicates,
            "palette-row-nav:sub-duplicates",
            GuiSection::Disk,
        ),
        (
            CommandPaletteDeepLink::LargeOld,
            "palette-row-nav:sub-large-old",
            GuiSection::Disk,
        ),
    ];

    // Also verify palette overlay actually renders every deep-link row key without duplicate Updates entry.
    dispatch_sync(&mut rt, GuiAction::ToggleCommandPalette);
    assert!(rt.state.command_palette.open);
    assert!(
        rt.find("palette-row-nav:open-updates").is_none(),
        "duplicate nav:open-updates row should be removed (GUI-26)"
    );
    for &(_, row_key, _) in expected {
        assert!(rt.find(row_key).is_some(), "missing palette row {row_key}");
    }
    dispatch_sync(&mut rt, GuiAction::CloseCommandPalette);

    // Execute every NavigateSubView deep-link and assert exact section + subview state.
    for &(link, _, expected_sec) in expected {
        dispatch_sync(
            &mut rt,
            GuiAction::ExecutePaletteAction(CommandPaletteAction::NavigateSubView(link)),
        );
        assert_eq!(rt.state.section, expected_sec, "wrong section for {link:?}");
        match link {
            CommandPaletteDeepLink::Orphans => {
                assert_eq!(rt.state.apps_subview, AppsSubView::Orphans);
            }
            CommandPaletteDeepLink::AiModels => {
                assert_eq!(rt.state.dev_caches_subview, DevCachesSubView::AiModels);
            }
            CommandPaletteDeepLink::AgentStorage => {
                assert_eq!(rt.state.dev_caches_subview, DevCachesSubView::AgentStorage);
            }
            CommandPaletteDeepLink::GitHygiene => {
                assert_eq!(rt.state.dev_caches_subview, DevCachesSubView::GitHygiene);
            }
            CommandPaletteDeepLink::CowVault => {
                assert_eq!(rt.state.recovery.sub_tab, RecoverySubTab::Vault);
            }
            CommandPaletteDeepLink::BootProfile => {
                assert_eq!(rt.state.monitor_subview, MonitorSubView::NetworkBoot);
            }
            CommandPaletteDeepLink::Permissions => {
                assert_eq!(rt.state.settings_tab, SettingsTab::Permissions);
            }
            CommandPaletteDeepLink::UpdatesAbout => {
                assert_eq!(rt.state.settings_tab, SettingsTab::UpdatesAbout);
            }
            CommandPaletteDeepLink::Persistence => {
                assert_eq!(rt.state.apps_subview, AppsSubView::Persistence);
            }
            CommandPaletteDeepLink::Secrets => {
                assert_eq!(rt.state.cleaner_subview, CleanerSubView::PrivacyHygiene);
            }
            CommandPaletteDeepLink::Duplicates => {
                assert_eq!(rt.state.disk_subview, DiskSubView::Duplicates);
            }
            CommandPaletteDeepLink::LargeOld => {
                assert_eq!(rt.state.disk_subview, DiskSubView::LargeOld);
            }
        }
    }
}

#[test]
fn detail_inspector_displays_deletion_mode_not_dev_deletion_mode() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Cleaner;
    state.deletion_mode = DeletionMode::Trash;
    state.dev_deletion_mode = DeletionMode::Shred;
    state.scan_summary = Some(ScanSummary {
        profile: ScanProfile::Quick,
        duration_ms: 5,
        total_bytes: 4096,
        selected_bytes: 0,
        items: vec![CleanItem {
            id: "sys.probe".to_string(),
            cleaner_id: "system.cache".to_string(),
            label: "Probe Cache Item".to_string(),
            path: PathBuf::from("/tmp/probe-cache"),
            allowed_root: None,
            size_bytes: 4096,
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
        }],
    });
    state.rebuild_cleaner_cache();
    state.selected_cleaner_item_id = Some("sys.probe".to_string());
    state.widgets.inspector_pane.set_open(true);

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.settle_all();

    let texts = collect_texts(&rt);
    assert!(
        texts.iter().any(|t| t == "Mode: Trash"),
        "cleaner inspector should display state.deletion_mode (Mode: Trash), got: {texts:?}"
    );
    assert!(
        !texts.iter().any(|t| t == "Mode: Shred"),
        "cleaner inspector leaked dev_deletion_mode (Mode: Shred): {texts:?}"
    );
}

#[test]
fn hygiene_ready_updates_independently_and_ephemeral_isolates_instances() {
    let backend = MockCoreBackend::new();
    let mut state_a = GuiState::from_backend(&backend);
    let state_b = GuiState::from_backend(&backend);

    // Pre-populate exact duplicates; HygieneReady must NOT wipe or mutate duplicates.
    state_a.duplicates = Some(DuplicateReport {
        scanned_files: 0,
        groups: Vec::new(),
        total_wasted_bytes: 12_345,
    });
    state_a.selected_hygiene_paths = BTreeSet::from([
        PathBuf::from("/tmp/keep-empty"),
        PathBuf::from("/tmp/stale-empty"),
    ]);
    state_a.apply_event(CoreEvent::HygieneReady(HygieneScanReport {
        empty_dirs: vec![PathBuf::from("/tmp/keep-empty")],
        broken_symlinks: vec![PathBuf::from("/tmp/broken-link")],
    }));
    assert_eq!(
        state_a.duplicates.as_ref().map(|d| d.total_wasted_bytes),
        Some(12_345)
    );
    assert_eq!(
        state_a.hygiene.as_ref().map(|h| h.empty_dirs.len()),
        Some(1)
    );
    assert!(
        state_a
            .selected_hygiene_paths
            .contains(&PathBuf::from("/tmp/keep-empty"))
    );
    assert!(
        !state_a
            .selected_hygiene_paths
            .contains(&PathBuf::from("/tmp/stale-empty"))
    );

    // GuiUiEphemeral isolates multiple GuiState instances cleanly.
    state_a
        .ephemeral
        .set_treemap_card_hovered(Some(PathBuf::from("/tmp/alpha")));
    state_a.ephemeral.update_disk_local(|d| {
        d.large_hist_hover = Some(2);
        d.pair_before_id = Some("snap-1".to_string());
    });
    assert!(
        state_a
            .ephemeral
            .is_treemap_card_hovered(std::path::Path::new("/tmp/alpha"))
    );
    assert!(
        !state_b
            .ephemeral
            .is_treemap_card_hovered(std::path::Path::new("/tmp/alpha"))
    );
    let b_disk = state_b
        .ephemeral
        .sync_disk_local(&state_b.disk_root, 0, Vec::new());
    assert_eq!(b_disk.large_hist_hover, None);
    assert_eq!(b_disk.pair_before_id, None);
}

#[tokio::test]
async fn real_backend_inspect_volume_space_breakdown_preserves_cached_cloud_apparent_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();
    std::fs::write(root.join("sample.bin"), vec![b'x'; 4096]).expect("write sample");

    let db = StorageDb::open_in_memory().expect("in-memory db");
    let paths = broomie_core::platform::StandardPaths::for_home(root.clone());
    let backend = RealCoreBackend::with_context(
        broomie_core::platform::PlatformProfile::detect(),
        paths,
        BroomieConfig::default(),
        Some(db),
    )
    .expect("real backend");

    // 1. Run ScanDisk so backend caches last_disk_scan_metrics.
    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ScanDisk {
                root: root.clone(),
                max_depth: Some(3),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("ScanDisk");
    let mut tree_size = 0u64;
    while let Ok(ev) = rx.try_recv() {
        if let CoreEvent::DiskTreeReady(tree) = ev {
            tree_size = tree.size_bytes;
        }
    }
    assert!(tree_size >= 4096);

    // 2. Dispatching InspectVolumeSpaceBreakdown with (0, 0) uses cached scanned_bytes & cloud_apparent_bytes.
    let (tx2, mut rx2) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::InspectVolumeSpaceBreakdown {
                root: root.clone(),
                scanned_bytes: 0,
                cloud_apparent_bytes: 0,
            },
            tx2,
            CancellationToken::new(),
        )
        .await
        .expect("InspectVolumeSpaceBreakdown");
    let mut breakdown_scanned = None;
    while let Ok(ev) = rx2.try_recv() {
        if let CoreEvent::VolumeSpaceBreakdownReady(b) = ev {
            breakdown_scanned = Some(b.scanned_bytes);
        }
    }
    assert_eq!(
        breakdown_scanned,
        Some(tree_size),
        "InspectVolumeSpaceBreakdown with (0, 0) must resolve cached ScanDisk metrics"
    );

    // 3. Passing explicit non-zero cloud_apparent_bytes preserves that exact value.
    let (tx3, mut rx3) = mpsc::channel(32);
    backend
        .execute(
            CoreCommand::InspectVolumeSpaceBreakdown {
                root,
                scanned_bytes: tree_size,
                cloud_apparent_bytes: 9_876_543,
            },
            tx3,
            CancellationToken::new(),
        )
        .await
        .expect("InspectVolumeSpaceBreakdown explicit cloud");
    let mut breakdown_cloud = None;
    while let Ok(ev) = rx3.try_recv() {
        if let CoreEvent::VolumeSpaceBreakdownReady(b) = ev {
            breakdown_cloud = Some(b.cloud_placeholder_apparent_bytes);
        }
    }
    assert_eq!(breakdown_cloud, Some(9_876_543));
}
