use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode, Language,
    ScanProfile,
};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::action::Action;

use crate::app::runtime::{
    DaemonJobsPollResult, FAST_UI_TICK, IDLE_UI_TICK, SpawnOutcome, TaskKind, TaskTracker,
    apply_daemon_jobs_poll_result, apply_tagged_core_msg, dispatch_core_command_in_tui,
    maybe_spawn_daemon_jobs_poll, should_poll_daemon_jobs, tui_ui_tick_interval,
};
use crate::app::state::BusyOp;
use broomie_core::MockCoreBackend;
use broomie_core::recovery::PartitionScheme;

use super::*;

#[test]
fn tui_direct_scan_actions_guard_before_wiping_state_and_notify_calmly() {
    use broomie_core::analyzer::{DiskTreeNode, HiddenSpaceInsight};
    use broomie_core::recovery::{
        LostPartitionCandidate, LostPartitionReport, LostPartitionStatus, MediaCategory,
        PartitionConfidence, PartitionDiscoverySource, Recoverability, RecoveryCandidate,
        RecoveryTier, RecoveryTimestamps, ValidationLevel,
    };
    use broomie_core::{BackgroundJobInfo, BackgroundJobState};

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Recovery),
    );
    let expected_banner =
        crate::i18n::tr(state.language, "tasks.already_running_short").to_string();

    // Seed existing recovery candidates + lost partition report
    state.recovery_subview = RecoverySubView::Partitions;
    state.recovery_candidates = vec![RecoveryCandidate {
        id: 7,
        tier: RecoveryTier::FilesystemMetadata,
        kind: "PNG".to_string(),
        category: MediaCategory::Image,
        extension: "png".to_string(),
        original_name: Some("keep-me.png".to_string()),
        virtual_path: Some("/keep-me.png".to_string()),
        offset: 4096,
        extents: Vec::new(),
        size_bytes: 2048,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::High,
        timestamps: RecoveryTimestamps::default(),
        resident_data: None,
    }];
    state.lost_partitions = Some(LostPartitionReport {
        source_path: PathBuf::from("/dev/disk9"),
        total_bytes: 1024 * 1024,
        sector_size: 512,
        primary_scheme: PartitionScheme::Gpt,
        backup_gpt_valid: true,
        partitions: vec![LostPartitionCandidate {
            index: 1,
            start_offset: 2048,
            size_bytes: 512 * 1024,
            filesystem: "ext4".to_string(),
            label: Some("DATA".to_string()),
            scheme_source: PartitionDiscoverySource::FilesystemSignatureScan,
            status: LostPartitionStatus::DeletedOrLost,
            confidence: PartitionConfidence::High,
            notes: Vec::new(),
        }],
        warnings: Vec::new(),
        read_only_notice: "read-only".to_string(),
    });

    // 1. Guard RecoveryOverrideFailingDrive & ScanLostPartition while scan.recovery_deep is active
    state.start_busy(BusyOp::RecoveryScan, None);
    state.confirm_modal = Some(ConfirmModal {
        title: "Override".to_string(),
        message: "Override".to_string(),
        action: ConfirmAction::RecoveryOverrideFailingDrive {
            source_path: PathBuf::from("/dev/disk9"),
        },
    });
    let eff_override = state.apply_action(Action::Confirm);
    assert!(eff_override.is_empty());
    assert_eq!(state.recovery_candidates.len(), 1);
    assert_eq!(
        state.status_banner.as_ref().map(|b| b.message.as_str()),
        Some(expected_banner.as_str())
    );

    state.status_banner = None;
    let eff_part = state.apply_action(Action::RecoveryScanSelectedPartition);
    assert!(eff_part.is_empty());
    assert_eq!(state.recovery_candidates.len(), 1);
    assert_eq!(
        state.status_banner.as_ref().map(|b| b.message.as_str()),
        Some(expected_banner.as_str())
    );
    state.clear_busy();

    // 2. Direct action triggers blocked when matching daemon job is running (zero local busyOps!)
    let mut daemon_jobs = Vec::new();
    for key in [
        "scan.recovery_deep",
        "scan.os_traces",
        "scan.ai_models",
        "scan.recovery_trash",
        "scan.pup_threats",
        "scan.filename_sanitize",
        "scan.media_elf_hygiene",
        "scan.cleaners",
        "scan.dev_caches",
        "scan.disk_tree",
        "scan.large_old",
        "scan.recovery_keywords",
        "scan.recovery_raid",
        "scan.ecmp_traceroute",
        "scan.remote_upgrade_plan",
        "scan.remote_disk_ssh",
    ] {
        daemon_jobs.push(BackgroundJobInfo {
            job_id: format!("job-{key}"),
            label: key.to_string(),
            state: BackgroundJobState::Running,
            started_at: Utc::now(),
            finished_at: None,
            event_count: 1,
            error: None,
            dedup_key: Some(key.to_string()),
        });
    }
    state.daemon_background_jobs = daemon_jobs;

    // ScanLostPartition blocked by daemon job
    state.status_banner = None;
    assert!(
        state
            .apply_action(Action::RecoveryScanSelectedPartition)
            .is_empty()
    );
    assert_eq!(state.recovery_candidates.len(), 1);
    assert_eq!(
        state.status_banner.as_ref().map(|b| b.message.as_str()),
        Some(expected_banner.as_str())
    );

    // Direct actions in 3166-3268 & 5706-5834
    for action in [
        Action::ScanOsTraces,
        Action::ScanAiModels,
        Action::OpenCleanerUndo,
        Action::ScanPupThreats,
        Action::ScanFilenameSanitize,
        Action::ScanCorruptedVideosAndElf,
    ] {
        state.status_banner = None;
        let eff = state.apply_action(action.clone());
        assert!(eff.is_empty(), "{action:?} must not spawn when active");
        assert_eq!(
            state.status_banner.as_ref().map(|b| b.message.as_str()),
            Some(expected_banner.as_str()),
            "{action:?} must emit tasks.already_running_short"
        );
    }

    // Dashboard Quick & Dev Clean (8778-8796)
    state.active_tab = TabId::Dashboard;
    for idx in [1usize, 2usize] {
        state.dashboard_action_selected = idx;
        state.status_banner = None;
        assert!(state.apply_action(Action::EnterItem).is_empty());
        assert_eq!(
            state.status_banner.as_ref().map(|b| b.message.as_str()),
            Some(expected_banner.as_str())
        );
    }

    // Disk tree drill-down (8869-8877) must not overwrite disk_drill_scanning_path
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;
    state.disk_tree = Some(DiskTreeNode {
        name: "root".to_string(),
        path: PathBuf::from("/tmp"),
        size_bytes: 100,
        apparent_bytes: 100,
        file_count: 1,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "deep_dir".to_string(),
            path: PathBuf::from("/tmp/deep_dir"),
            size_bytes: 100,
            apparent_bytes: 100,
            file_count: 1,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        }],
    });
    state.disk_selected = 0;
    state.disk_drill_scanning_path = None;
    state.status_banner = None;
    assert!(state.apply_action(Action::EnterItem).is_empty());
    assert!(state.disk_drill_scanning_path.is_none());
    assert_eq!(
        state.status_banner.as_ref().map(|b| b.message.as_str()),
        Some(expected_banner.as_str())
    );

    // ReviewInLargeOld (12123-12136) must not overwrite pending_large_files_root
    state.disk_subview = DiskSubView::Insights;
    state.hidden_space_insights = vec![HiddenSpaceInsight {
        id: "old_downloads_90d".to_string(),
        label: "Large old downloads".to_string(),
        path: PathBuf::from("/tmp/big"),
        size_bytes: 1024 * 1024,
        hint: "Review large old files".to_string(),
    }];
    state.disk_insights_selected = 0;
    state.pending_large_files_root = None;
    state.status_banner = None;
    assert!(state.apply_action(Action::EnterItem).is_empty());
    assert!(state.pending_large_files_root.is_none());
    assert_eq!(
        state.status_banner.as_ref().map(|b| b.message.as_str()),
        Some(expected_banner.as_str())
    );

    // Prompt scan triggers (13569-13801)
    for (prompt_action, seed) in [
        (PromptAction::RecoveryKeywordSearchSpec, "secret"),
        (PromptAction::RecoveryVirtualRaidSpec, "/dev/a,/dev/b"),
        (PromptAction::MonitorEcmpTarget, "1.1.1.1"),
        (PromptAction::MonitorRemoteUpgradeHosts, "host1"),
        (PromptAction::DiskRemoteSshUri, "user@host:/"),
    ] {
        state.status_banner = None;
        state.prompt_modal = Some(PromptModal::new("t", "h", seed, false, prompt_action));
        let eff = state.apply_action(Action::Confirm);
        assert!(eff.is_empty());
        assert_eq!(
            state.status_banner.as_ref().map(|b| b.message.as_str()),
            Some(expected_banner.as_str())
        );
    }
    assert!(!state.is_busy);
}

#[tokio::test]
async fn tui_daemon_jobs_tick_interval_auto_poll_and_completion_flash() {
    use broomie_core::events::{BackendMode, BackendRuntimeInfo, DaemonControl};
    use broomie_core::{BackgroundJobInfo, BackgroundJobState, DaemonStatusInfo};
    use std::sync::atomic::AtomicUsize;

    struct CountingDaemonControl {
        list_calls: Arc<AtomicUsize>,
    }

    impl DaemonControl for CountingDaemonControl {
        fn daemon_status<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<DaemonStatusInfo, BroomieError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("unused".to_string())) })
        }

        fn list_background_jobs<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<BackgroundJobInfo>, BroomieError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let calls = self.list_calls.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            })
        }

        fn submit_background_job<'life0, 'async_trait>(
            &'life0 self,
            _label: String,
            _cmd: CoreCommand,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<BackgroundJobInfo, BroomieError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("unused".to_string())) })
        }

        fn attach_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
            _events: mpsc::Sender<CoreEvent>,
            _cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<BackgroundJobInfo, BroomieError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("unused".to_string())) })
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
            Box::pin(async move { Ok((false, String::new())) })
        }
    }

    struct CountingDaemonBackend {
        inner: MockCoreBackend,
        list_calls: Arc<AtomicUsize>,
    }

    impl CoreBackend for CountingDaemonBackend {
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
        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }
        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }
        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
        fn runtime_info(&self) -> BackendRuntimeInfo {
            BackendRuntimeInfo {
                mode: BackendMode::Daemon {
                    pid: 1,
                    uptime_secs: 1,
                    active_jobs: 0,
                    persistent: false,
                    socket_path: "/tmp/test.sock".to_string(),
                },
                build_id: "test".to_string(),
            }
        }
        fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
            Some(Arc::new(CountingDaemonControl {
                list_calls: Arc::clone(&self.list_calls),
            }))
        }
    }

    let list_calls = Arc::new(AtomicUsize::new(0));
    let backend: Arc<dyn CoreBackend> = Arc::new(CountingDaemonBackend {
        inner: MockCoreBackend::new(),
        list_calls: Arc::clone(&list_calls),
    });
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    );
    let (poll_tx, mut poll_rx) = mpsc::channel(4);
    let mut in_flight = false;

    // 1. Idle: 0 polls, IDLE_UI_TICK (750ms)
    assert_eq!(tui_ui_tick_interval(&state), IDLE_UI_TICK);
    assert!(!should_poll_daemon_jobs(&state));
    assert!(!maybe_spawn_daemon_jobs_poll(
        &backend,
        &state,
        &mut in_flight,
        &poll_tx
    ));
    assert_eq!(list_calls.load(Ordering::SeqCst), 0);

    // 2. Jobs overlay open on Logs tab alone does NOT poll; Jobs tab DOES poll
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    assert!(!should_poll_daemon_jobs(&state));
    state.logs_jobs_tab = LogsJobsOverlayTab::Jobs;
    assert!(should_poll_daemon_jobs(&state));

    // In-flight guard prevents piling up concurrent polls
    assert!(maybe_spawn_daemon_jobs_poll(
        &backend,
        &state,
        &mut in_flight,
        &poll_tx
    ));
    assert!(in_flight);
    assert!(!maybe_spawn_daemon_jobs_poll(
        &backend,
        &state,
        &mut in_flight,
        &poll_tx
    ));
    let _ = poll_rx.recv().await.expect("poll result expected");
    in_flight = false;
    assert!(!in_flight);
    assert_eq!(list_calls.load(Ordering::SeqCst), 1);

    // 3. Running detached daemon job triggers FAST_UI_TICK (150ms) and polls even with overlay closed
    state.show_logs_jobs_overlay = false;
    let started_at = Utc::now() - chrono::Duration::seconds(3);
    let running_job = BackgroundJobInfo {
        job_id: "job-77".to_string(),
        label: "Background Disk Scan".to_string(),
        state: BackgroundJobState::Running,
        started_at,
        finished_at: None,
        event_count: 5,
        error: None,
        dedup_key: Some("scan.disk_tree".to_string()),
    };
    assert!(apply_daemon_jobs_poll_result(
        &mut state,
        DaemonJobsPollResult {
            status_info: None,
            jobs: Some(vec![running_job.clone()]),
        },
    ));
    assert!(state.has_running_daemon_jobs());
    assert_eq!(tui_ui_tick_interval(&state), FAST_UI_TICK);
    assert!(should_poll_daemon_jobs(&state));

    // Poll update with new event_count refreshes bottom progress bar detail
    let mut updated_job = running_job.clone();
    updated_job.event_count = 19;
    assert!(apply_daemon_jobs_poll_result(
        &mut state,
        DaemonJobsPollResult {
            status_info: None,
            jobs: Some(vec![updated_job]),
        },
    ));
    let snap_running = state
        .bottom_progress_snapshot()
        .expect("running daemon job snapshot");
    assert!(snap_running.detail.contains("19"));

    // Poll update transitioning Running -> Completed triggers completion flash & stops polling
    let mut completed_job = running_job;
    completed_job.state = BackgroundJobState::Completed;
    completed_job.event_count = 25;
    completed_job.finished_at = Some(Utc::now());
    assert!(apply_daemon_jobs_poll_result(
        &mut state,
        DaemonJobsPollResult {
            status_info: None,
            jobs: Some(vec![completed_job]),
        },
    ));
    assert!(!state.has_running_daemon_jobs());
    assert!(!should_poll_daemon_jobs(&state));
    let flash_snap = state
        .bottom_progress_snapshot()
        .expect("completion flash expected");
    assert_eq!(flash_snap.source, TuiBottomJobSource::CompletedNotice);
    assert!(flash_snap.title.contains("Background Disk Scan"));

    // Once 2.5s completion notice expires, bar clears cleanly and tick drops back to IDLE_UI_TICK
    assert!(state.prune_expired_completed_job(std::time::Instant::now() + Duration::from_secs(3)));
    assert!(state.bottom_progress_snapshot().is_none());
    assert!(!state.has_visible_bottom_progress());
    assert_eq!(tui_ui_tick_interval(&state), IDLE_UI_TICK);
}

#[test]
fn tui_jobs_overlay_renders_localized_labels_without_debug_text() {
    use broomie_core::{BackgroundJobInfo, BackgroundJobState};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Recovery),
    );
    state.upsert_active_task(
        BusyOp::RecoveryScan,
        TaskKind::ScanLostPartition,
        Some("Deep Scan".to_string()),
        None,
        Some(0.5),
    );
    state.daemon_background_jobs = vec![BackgroundJobInfo {
        job_id: "job-9".to_string(),
        label: "Disk Sweep".to_string(),
        state: BackgroundJobState::Completed,
        started_at: Utc::now() - chrono::Duration::seconds(5),
        finished_at: Some(Utc::now()),
        event_count: 12,
        error: None,
        dedup_key: Some("scan.disk_tree".to_string()),
    }];
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Jobs;

    let mut terminal = Terminal::new(TestBackend::new(120, 32)).expect("test terminal");
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.daemon_job_selected = 0;
        terminal
            .draw(|frame| super::runtime::render_app(frame, &mut state))
            .expect("render overlay local");
        let buf = terminal.backend().buffer();
        let mut rendered = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                rendered.push_str(buf[(x, y)].symbol());
            }
            rendered.push('\n');
        }
        assert!(
            !rendered.contains("ScanLostPartition")
                && !rendered.contains("RecoveryScan")
                && !rendered.contains("ID: local")
                && !rendered.contains("local"),
            "Jobs overlay must not expose raw debug TaskKind or hardcoded 'local' for {lang:?}:\n{rendered}"
        );
        let expected_op_title = BusyOp::RecoveryScan.display_title(lang);
        let expected_section = crate::i18n::tr(lang, "jobs.active_tasks_title");
        assert!(
            rendered.contains(&expected_op_title) && rendered.contains(expected_section),
            "Jobs overlay must show localized operation & section labels for {lang:?}:\n{rendered}"
        );

        // Selecting daemon job row shows localized status rather than raw Debug variant
        state.daemon_job_selected = 1;
        terminal
            .draw(|frame| super::runtime::render_app(frame, &mut state))
            .expect("render overlay daemon");
        let buf2 = terminal.backend().buffer();
        let mut rendered2 = String::new();
        for y in 0..buf2.area.height {
            for x in 0..buf2.area.width {
                rendered2.push_str(buf2[(x, y)].symbol());
            }
            rendered2.push('\n');
        }
        let expected_completed = crate::i18n::tr(lang, "jobs.status_completed");
        assert!(
            rendered2.contains(expected_completed),
            "Jobs inspector must show localized state {expected_completed:?} for {lang:?}:\n{rendered2}"
        );
        if lang == Language::Vi {
            assert!(
                !rendered2.contains("Completed"),
                "Vi Jobs inspector must not leak English Debug 'Completed':\n{rendered2}"
            );
        }
    }
}

#[test]
fn confirm_action_partial_eq_handles_explicit_items_and_hidden_space_insights() {
    use broomie_core::HiddenSpaceInsightAction;
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

    let item_a = CleanItem {
        id: "explicit.a".to_string(),
        cleaner_id: "explicit".to_string(),
        label: "Item A".to_string(),
        path: PathBuf::from("/tmp/explicit-a"),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 1,
        category: CleanerCategory::System,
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
    let mut item_b = item_a.clone();
    item_b.id = "explicit.b".to_string();

    assert_eq!(
        ConfirmAction::CleanExplicitItems {
            items: vec![item_a.clone()],
            mode: DeletionMode::Trash,
        },
        ConfirmAction::CleanExplicitItems {
            items: vec![item_a.clone()],
            mode: DeletionMode::Trash,
        }
    );
    assert_ne!(
        ConfirmAction::CleanExplicitItems {
            items: vec![item_a.clone()],
            mode: DeletionMode::Trash,
        },
        ConfirmAction::CleanExplicitItems {
            items: vec![item_a.clone()],
            mode: DeletionMode::Permanent,
        }
    );
    assert_ne!(
        ConfirmAction::CleanExplicitItems {
            items: vec![item_a],
            mode: DeletionMode::Trash,
        },
        ConfirmAction::CleanExplicitItems {
            items: vec![item_b],
            mode: DeletionMode::Trash,
        }
    );

    assert_eq!(
        ConfirmAction::CleanHiddenSpaceInsight {
            insight_id: "docker_system".to_string(),
            action: HiddenSpaceInsightAction::DockerSystemPrune,
        },
        ConfirmAction::CleanHiddenSpaceInsight {
            insight_id: "docker_system".to_string(),
            action: HiddenSpaceInsightAction::DockerSystemPrune,
        }
    );
    assert_ne!(
        ConfirmAction::CleanHiddenSpaceInsight {
            insight_id: "docker_system".to_string(),
            action: HiddenSpaceInsightAction::DockerSystemPrune,
        },
        ConfirmAction::CleanHiddenSpaceInsight {
            insight_id: "mise_prune".to_string(),
            action: HiddenSpaceInsightAction::DockerSystemPrune,
        }
    );
    assert_ne!(
        ConfirmAction::CleanHiddenSpaceInsight {
            insight_id: "docker_system".to_string(),
            action: HiddenSpaceInsightAction::DockerSystemPrune,
        },
        ConfirmAction::CleanHiddenSpaceInsight {
            insight_id: "docker_system".to_string(),
            action: HiddenSpaceInsightAction::MisePrune,
        }
    );
}

#[tokio::test]
async fn scoped_core_error_and_cancellation_clear_pending_flags_without_wiping_concurrent_tasks() {
    use broomie_core::analyzer::{AppRemnant, AppSource, InstalledApp, RemnantKind};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);

    // 1. Concurrent busy tasks: failing CleanerScan must NOT wipe DiskTree or its pending path
    let root_cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(root_cancel.clone());
    let wait_backend: Arc<dyn CoreBackend> = Arc::new(ProbeBackend::new(TaskBehavior::WaitCancel));
    let (tx, mut rx) = mpsc::channel(32);

    assert_eq!(
        dispatch_core_command_in_tui(
            &mut tracker,
            &mut state,
            &wait_backend,
            CoreCommand::ScanCleaners {
                profile: ScanProfile::Quick,
                filter: None,
                idle_days_override: None,
                include_recent_projects: true,
                sweep_days: None,
            },
            &tx,
        ),
        SpawnOutcome::Spawned
    );
    assert_eq!(
        dispatch_core_command_in_tui(
            &mut tracker,
            &mut state,
            &wait_backend,
            CoreCommand::ScanDisk {
                root: PathBuf::from("/tmp/disk-concurrent"),
                max_depth: Some(2),
            },
            &tx,
        ),
        SpawnOutcome::Spawned
    );
    state.start_busy(BusyOp::CleanerScan, Some("Cleaning".to_string()));
    state.start_busy(BusyOp::DiskTree, Some("Disk".to_string()));
    state.pending_clean_safe_after_scan = true;
    state.disk_drill_scanning_path = Some(PathBuf::from("/tmp/disk-concurrent"));

    // 1. Unscoped apply_event(CoreEvent::Error) must NOT wipe concurrent busy_ops via global clear_busy
    state.apply_event(CoreEvent::Error("unscoped failure".to_string()));
    assert!(state.is_busy);
    assert!(state.busy_ops.contains(&BusyOp::CleanerScan));
    assert!(state.busy_ops.contains(&BusyOp::DiskTree));

    // 2. Scoped error finishes only CleanerScan and clears its pending flag while keeping DiskTree active
    assert!(apply_tagged_core_msg(
        super::runtime::TaggedCoreMsg::Event {
            kind: TaskKind::CleanerScan,
            generation: 1,
            event: Box::new(CoreEvent::Error("cleaner scan failed".to_string())),
        },
        &mut tracker,
        &mut state,
    ));
    assert!(!state.pending_clean_safe_after_scan);
    assert!(!state.busy_ops.contains(&BusyOp::CleanerScan));
    assert!(
        state.is_busy,
        "concurrent DiskTree must keep state.is_busy active"
    );
    assert!(
        state.busy_ops.contains(&BusyOp::DiskTree),
        "CleanerScan error must not wipe concurrent DiskTree"
    );
    assert_eq!(
        state.disk_drill_scanning_path,
        Some(PathBuf::from("/tmp/disk-concurrent"))
    );

    // Clean up waiting probe tasks cleanly
    root_cancel.cancel();
    while rx.try_recv().is_ok() {}

    // 3. Each of the 7 stranded flags resets on its own scoped CoreEvent::Error AND cancellation
    let mut state2 = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    let cancel2 = CancellationToken::new();
    let mut tracker2 = TaskTracker::new(cancel2.clone());
    let (tx2, mut rx2) = mpsc::channel(32);
    for cmd in [
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Quick,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        },
        CoreCommand::RunSmartCareScan,
        CoreCommand::CleanItems {
            items: Vec::new(),
            mode: DeletionMode::DryRun,
            allow_active: false,
        },
        CoreCommand::ImportWinapp2Ini {
            source_label: "winapp2.ini".to_string(),
            ini_content: String::new(),
            expected_sha256: None,
            dry_run: true,
            trim_installed: false,
        },
        CoreCommand::ScanDisk {
            root: PathBuf::from("/tmp/drill"),
            max_depth: Some(2),
        },
        CoreCommand::ScanAppLeftovers {
            app_identifier: "dev.broomie.test".to_string(),
        },
    ] {
        assert_eq!(
            dispatch_core_command_in_tui(&mut tracker2, &mut state2, &wait_backend, cmd, &tx2),
            SpawnOutcome::Spawned
        );
    }

    let app = InstalledApp {
        name: "TestApp".to_string(),
        identifier: "dev.broomie.test".to_string(),
        version: Some("1.0".to_string()),
        install_path: Some(PathBuf::from("/opt/TestApp")),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    state2.open_uninstall_review(app, &[]);
    assert!(state2.uninstall_review.as_ref().is_some_and(|r| r.scanning));
    state2.pending_clean_safe_after_scan = true;
    state2.pending_smart_care_after_scan = true;
    state2.pending_large_files_clean = true;
    state2.pending_basket_clean_refresh = true;
    state2.pending_winapp2_import_path = Some(PathBuf::from("/tmp/winapp2.ini"));
    state2.disk_drill_scanning_path = Some(PathBuf::from("/tmp/drill"));

    for kind in [
        TaskKind::CleanerScan,
        TaskKind::SmartCareScan,
        TaskKind::Clean,
        TaskKind::ImportWinapp2Ini,
        TaskKind::DiskTree,
        TaskKind::ToolsApps,
    ] {
        assert!(apply_tagged_core_msg(
            super::runtime::TaggedCoreMsg::Event {
                kind,
                generation: 1,
                event: Box::new(CoreEvent::Error(format!("{kind:?} error"))),
            },
            &mut tracker2,
            &mut state2,
        ));
    }

    cancel2.cancel();
    while rx2.try_recv().is_ok() {}

    assert!(!state2.pending_clean_safe_after_scan);
    assert!(!state2.pending_smart_care_after_scan);
    assert!(!state2.pending_large_files_clean);
    assert!(!state2.pending_basket_clean_refresh);
    assert!(state2.pending_winapp2_import_path.is_none());
    assert!(state2.disk_drill_scanning_path.is_none());
    assert!(!state2.uninstall_review.as_ref().is_some_and(|r| r.scanning));

    // Same 7 flags also clear via CancelActiveTask
    let app2 = InstalledApp {
        name: "TestApp2".to_string(),
        identifier: "dev.broomie.test2".to_string(),
        version: Some("1.0".to_string()),
        install_path: Some(PathBuf::from("/opt/TestApp2")),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    state2.open_uninstall_review(
        app2,
        &[AppRemnant {
            app_name: "TestApp2".to_string(),
            path: PathBuf::from("/tmp/remnant"),
            size_bytes: 100,
            kind: RemnantKind::Cache,
        }],
    );
    if let Some(rev) = &mut state2.uninstall_review {
        rev.scanning = true;
    }
    state2.pending_clean_safe_after_scan = true;
    state2.pending_smart_care_after_scan = true;
    state2.pending_large_files_clean = true;
    state2.pending_basket_clean_refresh = true;
    state2.pending_winapp2_import_path = Some(PathBuf::from("/tmp/winapp2.ini"));
    state2.disk_drill_scanning_path = Some(PathBuf::from("/tmp/drill"));

    for kind in [
        TaskKind::CleanerScan,
        TaskKind::SmartCareScan,
        TaskKind::Clean,
        TaskKind::ImportWinapp2Ini,
        TaskKind::DiskTree,
        TaskKind::ToolsApps,
    ] {
        state2.clear_pending_flags_for_task(kind);
    }
    assert!(!state2.pending_clean_safe_after_scan);
    assert!(!state2.pending_smart_care_after_scan);
    assert!(!state2.pending_large_files_clean);
    assert!(!state2.pending_basket_clean_refresh);
    assert!(state2.pending_winapp2_import_path.is_none());
    assert!(state2.disk_drill_scanning_path.is_none());
    assert!(!state2.uninstall_review.as_ref().is_some_and(|r| r.scanning));
}

#[test]
fn dev_cache_sweep_inspection_returns_effect_instead_of_blocking_apply_action() {
    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);

    let fx_opt = state.apply_action(Action::SelectToolsSubView(ToolsSubView::Optimize));
    assert!(
        fx_opt
            .iter()
            .any(|e| matches!(e, TuiEffect::InspectDevCacheSweepSteps { .. })),
        "Optimize subview entry must offload dev sweep inspection via TuiEffect"
    );

    let fx_toggle = state.apply_action(Action::ToggleDevCacheSweepSchedule);
    assert!(
        fx_toggle
            .iter()
            .any(|e| matches!(e, TuiEffect::InspectDevCacheSweepSteps { .. })),
        "ToggleDevCacheSweepSchedule must offload dev sweep inspection via TuiEffect"
    );
}

#[test]
fn five_group_ux_about_update_and_settings_shortcuts_work() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use crate::action::map_key_event;

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);

    // 1. 1..=9 & 0 digit keys map cleanly to the 5-group primary tabs.
    let expected_digits = [
        ('1', TabId::Dashboard),
        ('2', TabId::Cleaner),
        ('3', TabId::DevCaches),
        ('4', TabId::Disk),
        ('5', TabId::Apps),
        ('6', TabId::Optimize),
        ('7', TabId::Recovery),
        ('8', TabId::Monitor),
        ('9', TabId::Agents),
        ('0', TabId::Settings),
    ];
    for (ch, tab) in expected_digits {
        let ev = KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE);
        assert_eq!(map_key_event(ev, &state), Action::SelectTab(tab));
    }

    // 2. ',' and Alt+, open Settings everywhere except plain ',' inside Recovery::SessionsImaging.
    let comma = KeyEvent::new(KeyCode::Char(','), KeyModifiers::NONE);
    let alt_comma = KeyEvent::new(KeyCode::Char(','), KeyModifiers::ALT);
    assert_eq!(
        map_key_event(comma, &state),
        Action::SelectTab(TabId::Settings)
    );
    assert_eq!(
        map_key_event(alt_comma, &state),
        Action::SelectTab(TabId::Settings)
    );

    state.active_tab = TabId::Recovery;
    state.recovery_subview = RecoverySubView::SessionsImaging;
    assert_eq!(map_key_event(comma, &state), Action::RecoveryHexStep(-1));
    assert_eq!(
        map_key_event(alt_comma, &state),
        Action::SelectTab(TabId::Settings)
    );

    // 3. 'R' switches to Recovery outside Agents / Update.
    state.active_tab = TabId::Dashboard;
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT),
            &state
        ),
        Action::SelectTab(TabId::Recovery)
    );

    // 4. TabId::Update [A] Auto-Check toggle, [X] Clear Skip, and '0' inside UpdateAvailablePrompt.
    state.apply_action(Action::SelectTab(TabId::Update));
    assert_eq!(state.active_tab, TabId::Update);
    let orig_auto = state.config.auto_check_updates;
    let fx_auto = state.apply_action(Action::ToggleAutoCheckUpdates);
    assert_eq!(state.config.auto_check_updates, !orig_auto);
    assert!(
        fx_auto
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::SaveConfig(_))))
    );

    state.config.skipped_update_version = Some("9.9.9".to_string());
    let fx_clear = state.apply_action(Action::ResetSkippedUpdateVersion);
    assert!(state.config.skipped_update_version.is_none());
    assert!(
        fx_clear
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::SaveConfig(_))))
    );

    state.active_tab = TabId::Dashboard;
    state.confirm_modal = Some(ConfirmModal {
        title: "Update".into(),
        message: "Available".into(),
        action: ConfirmAction::UpdateAvailablePrompt,
    });
    let mapped_zero = map_key_event(
        KeyEvent::new(KeyCode::Char('0'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(mapped_zero, Action::OpenUpdateNotesFromModal);
    state.apply_action(mapped_zero);
    assert_eq!(state.active_tab, TabId::Update);
    assert!(state.confirm_modal.is_none());

    // 5. TabId::About: [y]/[c] CopySystemInfo, [u] -> Update, [?] -> help.
    state.apply_action(Action::SelectTab(TabId::About));
    assert_eq!(state.active_tab, TabId::About);
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE),
            &state
        ),
        Action::CopySystemInfo
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
            &state
        ),
        Action::CopySystemInfo
    );
    let fx_copy = state.apply_action(Action::CopySystemInfo);
    assert!(fx_copy.iter().any(|e| matches!(
        e,
        TuiEffect::CopyClipboard(text)
            if text.contains("broomie v") && text.contains(&state.profile.arch)
    )));
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE),
            &state
        ),
        Action::SelectTab(TabId::Update)
    );
    state.show_help = false;
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('?'), KeyModifiers::SHIFT),
        &state,
    ));
    assert!(state.show_help);
}

#[test]
fn tui_first_run_hint_banner_lifecycle_and_seven_languages() {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use crate::map_key_event;

    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let cfg = BroomieConfig::default();
    let profile = MockCoreBackend::new().profile();

    // 1. Fresh home without config.toml or tui_prefs.json shows the first-run hint banner.
    let mut state = AppState::new(profile.clone(), cfg.clone(), paths.clone(), None);
    assert!(state.show_first_run_hint);

    // 2. Renders cleanly in all 7 supported languages with localized keys.
    for lang in Language::ALL {
        let mut terminal = Terminal::new(TestBackend::new(140, 32)).expect("test terminal");
        state.language = lang;
        terminal
            .draw(|frame| super::runtime::render_app(frame, &mut state))
            .expect("render first-run banner");
        assert!(state.first_run_banner_area.height > 0);
        let buf = terminal.backend().buffer();
        let mut rendered = String::new();
        for y in 0..buf.area.height {
            let mut x = 0;
            while x < buf.area.width {
                let sym = buf[(x, y)].symbol();
                rendered.push_str(sym);
                let step =
                    u16::try_from(unicode_width::UnicodeWidthStr::width(sym).max(1)).unwrap_or(1);
                x += step;
            }
            rendered.push('\n');
        }
        let expected_title = crate::i18n::tr(lang, "tui.first_run.title");
        let expected_dismiss = crate::i18n::tr(lang, "tui.first_run.dismiss");
        assert!(
            rendered.contains(expected_title) && rendered.contains(expected_dismiss),
            "first-run banner missing localized text for {lang:?}:\n{rendered}"
        );
    }

    // 3. Dismissible via `d` (DismissToasts) or `Esc` (Cancel) and persists across relaunches.
    let dismiss_key = map_key_event(
        KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
        &state,
    );
    state.apply_action(dismiss_key);
    assert!(!state.show_first_run_hint);
    assert!(state.first_run_hint_dismissed);

    // Toggling reduced_motion must preserve `first_run_hint_dismissed`.
    state.set_reduced_motion(true);
    let prefs = crate::export::load_tui_prefs(&paths.config_dir);
    assert!(prefs.reduced_motion);
    assert!(prefs.first_run_hint_dismissed);

    let relaunched = AppState::new(profile.clone(), cfg.clone(), paths.clone(), None);
    assert!(
        !relaunched.show_first_run_hint,
        "dismissed first-run banner must not reappear on subsequent launches"
    );

    // 4. Esc and mouse click also dismiss when shown.
    let tmp_esc = tempfile::tempdir().expect("tempdir esc");
    let esc_paths = StandardPaths::for_home(tmp_esc.path().to_path_buf());
    let mut esc_state = AppState::new(profile.clone(), cfg.clone(), esc_paths, None);
    assert!(esc_state.show_first_run_hint);
    let esc_action = map_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &esc_state);
    esc_state.apply_action(esc_action);
    assert!(!esc_state.show_first_run_hint);

    let tmp_click = tempfile::tempdir().expect("tempdir click");
    let click_paths = StandardPaths::for_home(tmp_click.path().to_path_buf());
    let mut click_state = AppState::new(profile.clone(), cfg.clone(), click_paths, None);
    let mut click_terminal = Terminal::new(TestBackend::new(140, 32)).expect("test terminal");
    click_terminal
        .draw(|frame| super::runtime::render_app(frame, &mut click_state))
        .expect("render click banner");
    let click_rect = click_state.first_run_banner_area;
    assert!(click_rect.width > 0 && click_rect.height > 0);
    click_state.apply_action(Action::MouseClick(click_rect.x, click_rect.y));
    assert!(!click_state.show_first_run_hint);

    // 5. Existing config.toml suppresses the first-run hint banner even without tui_prefs.json.
    let tmp_cfg = tempfile::tempdir().expect("tempdir existing config");
    let cfg_paths = StandardPaths::for_home(tmp_cfg.path().to_path_buf());
    let cfg_file = cfg_paths.broomie_config_path();
    std::fs::create_dir_all(cfg_file.parent().expect("config parent")).expect("mkdir config");
    std::fs::write(&cfg_file, "# existing config\n").expect("write config.toml");
    let existing_state = AppState::new(profile, cfg, cfg_paths, None);
    assert!(!existing_state.show_first_run_hint);
}
