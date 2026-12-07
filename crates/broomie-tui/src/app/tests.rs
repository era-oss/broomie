use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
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
use crate::error::TuiError;

use super::runtime::{
    GUARD_PANIC_ACTIVE, TaskKind, TaskTracker, apply_tagged_core_msg,
    claim_panic_restore_for_thread, handle_shutdown_daemon_effect, prepare_force_update_backend,
};
use super::state::BusyOp;
use broomie_core::MockCoreBackend;
use broomie_core::recovery::{DriveEntry, EncryptionStatus, PartitionScheme};

use super::*;

#[test]
fn sanitize_drive_image_stem_handles_windows_and_special_ids() {
    assert_eq!(sanitize_drive_image_stem("D:"), "D");
    assert_eq!(sanitize_drive_image_stem("C:\\"), "C");
    assert_eq!(sanitize_drive_image_stem("/dev/nvme0n1p2"), "dev_nvme0n1p2");
    assert_eq!(sanitize_drive_image_stem("disk-1_p2"), "disk-1_p2");
    assert_eq!(sanitize_drive_image_stem("___"), "drive");
    assert_eq!(sanitize_drive_image_stem(":::"), "drive");
    assert_eq!(sanitize_drive_image_stem(""), "drive");
}

#[test]
fn recovery_create_image_gates_behind_confirm_modal_with_sanitized_path() {
    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Recovery),
    );
    state.recovery_subview = RecoverySubView::SessionsImaging;
    state.recovery_export_dest = PathBuf::from("/tmp/recovery-out");
    state.recovery_drives = vec![DriveEntry {
        id: "D:".to_string(),
        name: "Data Drive".to_string(),
        device_path: PathBuf::from("\\\\.\\D:"),
        mount_points: vec![PathBuf::from("D:\\")],
        total_bytes: 1024 * 1024,
        sector_size: 512,
        filesystem: Some("NTFS".to_string()),
        removable: true,
        is_ssd: Some(false),
        is_system_volume: false,
        encryption: EncryptionStatus::Unencrypted,
        scheme: PartitionScheme::Gpt,
    }];
    state.recovery_drive_selected = 0;

    let effects = state.apply_action(Action::RecoveryCreateImage);
    assert!(
        effects.is_empty(),
        "Action::RecoveryCreateImage must not dispatch CreateDiskImage before confirmation"
    );
    let modal = state
        .confirm_modal
        .as_ref()
        .expect("ConfirmModal should be opened");
    assert!(modal.message.contains("\\\\.\\D:"));
    assert!(modal.message.contains("D.img"));
    assert!(!modal.message.contains("D:.img"));
    assert_eq!(
        modal.action,
        ConfirmAction::RecoveryCreateImage {
            source_path: PathBuf::from("\\\\.\\D:"),
            dest_img_path: PathBuf::from("/tmp/recovery-out/D.img"),
        }
    );

    let confirmed = state.apply_action(Action::Confirm);
    assert!(state.confirm_modal.is_none());
    assert!(confirmed.iter().any(|eff| matches!(
        eff,
        TuiEffect::DispatchCore(CoreCommand::CreateDiskImage {
            source_path,
            dest_img_path,
            ..
        }) if source_path == &PathBuf::from("\\\\.\\D:")
            && dest_img_path == &PathBuf::from("/tmp/recovery-out/D.img")
    )));
}

struct MockTerminalOps;

impl TerminalOps for MockTerminalOps {
    fn enter(&mut self) -> Result<(), TuiError> {
        Ok(())
    }

    fn leave(&mut self) -> Result<(), TuiError> {
        Ok(())
    }
}

enum TaskBehavior {
    WaitCancel,
    EmitError(String),
    ReturnErr(String),
    PanicNow,
}

struct ProbeBackend {
    inner: MockCoreBackend,
    tokens: Arc<Mutex<Vec<(String, CancellationToken)>>>,
    behavior: TaskBehavior,
}

impl ProbeBackend {
    fn new(behavior: TaskBehavior) -> Self {
        Self {
            inner: MockCoreBackend::new(),
            tokens: Arc::new(Mutex::new(Vec::new())),
            behavior,
        }
    }
}

impl CoreBackend for ProbeBackend {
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
        let tag = format!("{cmd:?}");
        let tokens = self.tokens.clone();
        let mode = match &self.behavior {
            TaskBehavior::WaitCancel => 0,
            TaskBehavior::EmitError(s) => {
                let msg = s.clone();
                return Box::pin(async move {
                    if let Err(send_err) = events.send(CoreEvent::Error(msg)).await {
                        tracing::debug!(%send_err, "probe event send failed");
                    }
                    Ok(())
                });
            }
            TaskBehavior::ReturnErr(s) => {
                let msg = s.clone();
                return Box::pin(async move { Err(BroomieError::Other(msg)) });
            }
            TaskBehavior::PanicNow => 2,
        };
        Box::pin(async move {
            if mode == 2 {
                panic!("simulated backend worker panic");
            }
            tokens
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((tag, cancel.clone()));
            tokio::select! {
                _ = cancel.cancelled() => Err(BroomieError::Cancelled),
                _ = tokio::time::sleep(Duration::from_millis(80)) => Ok(()),
            }
        })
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
}

#[tokio::test]
async fn task_kind_does_not_alias_distinct_commands_or_cancel_siblings() {
    let root_cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(root_cancel.clone());
    let backend = Arc::new(ProbeBackend::new(TaskBehavior::WaitCancel));
    let (tx, mut rx) = mpsc::channel(64);

    let distinct_cmds = vec![
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Quick,
            filter: None,
            idle_days_override: None,
            include_recent_projects: false,
            sweep_days: None,
        },
        CoreCommand::RunSmartCareScan,
        CoreCommand::ScanExternalVolume {
            root: PathBuf::from("/tmp"),
        },
        CoreCommand::GetAutoStartStatus,
        CoreCommand::GetTouchIdStatus,
        CoreCommand::ScanUniversalApps { root: None },
        CoreCommand::ListSentinelEvents { limit: 10 },
        CoreCommand::AcknowledgeSentinelEvent { id: 1 },
        CoreCommand::ListSnapshots,
        CoreCommand::BrowseSnapshotDir {
            snapshot_id: "snap-1".to_string(),
            rel_path: PathBuf::new(),
        },
        CoreCommand::InspectRecoverySource {
            source_path: PathBuf::from("/dev/null"),
            unlocked_session_id: None,
        },
        CoreCommand::CheckRecoveryDestination {
            source_path: PathBuf::from("/dev/null"),
            dest_dir: PathBuf::from("/tmp"),
        },
        CoreCommand::ReadRecoverySourceHex {
            source_path: PathBuf::from("/dev/null"),
            offset: 0,
            length: 64,
        },
        CoreCommand::PreviewRecoveryCandidate {
            session_id: "sess-1".to_string(),
            candidate_id: 1,
            unlocked_session_id: None,
        },
        CoreCommand::ListRecoverySessions { limit: 10 },
        CoreCommand::LoadRecoverySession {
            session_id: "sess-1".to_string(),
            category: None,
            recoverability: None,
            search: None,
            limit: 10,
            offset: 0,
        },
        CoreCommand::DeleteRecoverySession {
            session_id: "sess-1".to_string(),
        },
        CoreCommand::FindAppRemnants { app_filter: None },
        CoreCommand::ListInstalledApps,
        CoreCommand::ScanCloudStorage,
        CoreCommand::DeduplicateGroupZeroLoss {
            keep: PathBuf::from("/tmp/keep"),
            targets: vec![PathBuf::from("/tmp/dup")],
            action: broomie_core::analyzer::DedupeAction::Reflink,
            dry_run: true,
        },
        CoreCommand::SaveDiskSnapshot {
            root: PathBuf::from("/tmp"),
            label: None,
            max_depth: Some(2),
        },
        CoreCommand::ListDiskSnapshots {
            root: None,
            limit: 10,
        },
        CoreCommand::DiffDiskSnapshots {
            before_id: "s1".to_string(),
            after_id: None,
            root: None,
            max_entries: 10,
        },
        CoreCommand::DeleteDiskSnapshot {
            id: "s1".to_string(),
        },
        CoreCommand::ExportDiskSnapshotNcdu {
            snapshot_id: None,
            root: Some(PathBuf::from("/tmp")),
            out_path: PathBuf::from("/tmp/out.ncdu.json"),
        },
        CoreCommand::ScanAppFactoryReset {
            app: Box::new(broomie_core::analyzer::InstalledApp {
                name: "TestApp".to_string(),
                identifier: "com.test.app".to_string(),
                version: None,
                source: broomie_core::analyzer::AppSource::Pacman,
                install_path: None,
                estimated_size_bytes: None,
                installed_at: None,
                icon_path: None,
            }),
        },
        CoreCommand::ScanForcedUninstall {
            target: PathBuf::from("/tmp/TestApp.app"),
        },
        CoreCommand::BuildSentinelLeftoverItems { event_id: 1 },
        CoreCommand::InspectBrowserDomainStorage,
        CoreCommand::ListBrowserExtensions,
        CoreCommand::SamplePredictiveSmart,
        CoreCommand::GenerateCleanupPlan {
            profile: ScanProfile::Deep,
            deletion_mode: DeletionMode::Trash,
            filter: None,
        },
        CoreCommand::ScanAiModels,
        CoreCommand::ScanAgentStorage,
        CoreCommand::ScanGitHygiene {
            roots: vec![PathBuf::from("/tmp")],
        },
        CoreCommand::ScanDevInfra,
        CoreCommand::AuditPersistence {
            hide_verified_os: true,
        },
        CoreCommand::LookupVirusTotalHash {
            sha256: "a".repeat(64),
        },
        CoreCommand::InspectFileMetadata {
            path: PathBuf::from("/tmp/photo.jpg"),
        },
        CoreCommand::ScrubFileMetadata {
            paths: vec![PathBuf::from("/tmp/photo.jpg")],
            dry_run: true,
        },
        CoreCommand::ScanOsTraces,
        CoreCommand::AuditSecretHygiene { max_files: 100 },
        CoreCommand::FixSshKeyPermissions {
            path: PathBuf::from("/tmp/.ssh/id_ed25519"),
            dry_run: true,
        },
        CoreCommand::AuditPrivacyPermissions,
        CoreCommand::ProbeVolumeSanitization {
            path: PathBuf::from("/tmp"),
        },
        CoreCommand::InspectVolumeSpaceBreakdown {
            root: PathBuf::from("/tmp"),
            scanned_bytes: 1024,
            cloud_apparent_bytes: 0,
        },
        CoreCommand::CleanCollectorBasket {
            items: Vec::new(),
            mode: DeletionMode::DryRun,
            allow_nested_project_markers: false,
        },
        CoreCommand::PlanUniversalUpgrade {
            policy_override: None,
        },
        CoreCommand::ApplyUniversalUpgrade {
            plan: Box::new(broomie_core::analyzer::UpgradePlan {
                generated_at: chrono::Utc::now(),
                policy: broomie_core::analyzer::UpgradePolicy::default(),
                checked_managers: Vec::new(),
                items: Vec::new(),
                ready_count: 0,
                skipped_pinned_count: 0,
                skipped_cooldown_count: 0,
                manual_only_count: 0,
            }),
            dry_run: true,
        },
        CoreCommand::ExportMachineBundle { out_path: None },
        CoreCommand::DiffMachineBundles {
            baseline_path: PathBuf::from("/tmp/bundle.json"),
        },
        CoreCommand::CreateDdrescueImage {
            source_path: PathBuf::from("/tmp/src.img"),
            image_path: PathBuf::from("/tmp/out.img"),
            mapfile_path: PathBuf::from("/tmp/out.map"),
            options: broomie_core::recovery::DdrescueOptions::default(),
        },
        CoreCommand::SearchLostPartitions {
            source_path: PathBuf::from("/tmp/src.img"),
        },
        CoreCommand::ScanLostPartition {
            source_path: PathBuf::from("/tmp/src.img"),
            partition_offset: 0,
            partition_length: 1024,
            config: Box::new(broomie_core::recovery::RecoveryScanConfig {
                source_path: PathBuf::from("/tmp/src.img"),
                source_kind: broomie_core::recovery::RecoverySourceKind::Image,
                mode: broomie_core::recovery::ScanMode::UnusedOnly,
                categories: broomie_core::recovery::ScanCategories::all(),
                max_candidates: Some(10),
                max_file_size: None,
                include_resident_data: false,
            }),
            unlocked_session_id: None,
        },
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: Some(false),
        },
        CoreCommand::SampleDeepSensors,
        CoreCommand::ProfileBootTime,
    ];

    // Verify pairwise distinct TaskKinds for all of the above
    let mut kinds = HashSet::new();
    for cmd in &distinct_cmds {
        let kind = TaskKind::from_command(cmd);
        assert!(
            kinds.insert(kind),
            "TaskKind aliased for command {cmd:?}: {kind:?}"
        );
    }

    for cmd in distinct_cmds {
        tracker.spawn(backend.clone(), cmd, tx.clone());
    }
    tokio::time::sleep(Duration::from_millis(25)).await;

    {
        let recorded = backend.tokens.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(recorded.len(), kinds.len());
        for (tag, tok) in recorded.iter() {
            assert!(
                !tok.is_cancelled(),
                "distinct sibling task `{tag}` must not be cancelled"
            );
        }
    }

    // Re-spawning the SAME cancellable scan kind MUST cancel the older generation
    tracker.spawn(backend.clone(), CoreCommand::RunSmartCareScan, tx.clone());
    tokio::time::sleep(Duration::from_millis(25)).await;
    {
        let recorded = backend.tokens.lock().unwrap_or_else(|e| e.into_inner());
        let smart_care_tokens: Vec<&CancellationToken> = recorded
            .iter()
            .filter(|(tag, _)| tag.starts_with("RunSmartCareScan"))
            .map(|(_, tok)| tok)
            .collect();
        assert_eq!(smart_care_tokens.len(), 2);
        assert!(
            smart_care_tokens[0].is_cancelled(),
            "re-spawning same cancellable scan must cancel prior generation"
        );
        assert!(!smart_care_tokens[1].is_cancelled());
    }

    root_cancel.cancel();
    while rx.try_recv().is_ok() {}
}

#[tokio::test]
async fn task_tracker_error_and_panic_termination_clear_is_busy() {
    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);

    // 1. CoreEvent::Error from a spawned task clears is_busy and triggers redraw
    let root_cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(root_cancel.clone());
    let err_backend = Arc::new(ProbeBackend::new(TaskBehavior::EmitError(
        "disk inspect failed".to_string(),
    )));
    let (tx, mut rx) = mpsc::channel(32);

    state.sentinel_toggle_pending = true;
    state.auto_start_toggle_pending = true;
    state.start_busy(BusyOp::SentinelService, Some("Updating".to_string()));
    assert!(state.is_busy);
    tracker.spawn(
        Arc::new(ProbeBackend::new(TaskBehavior::EmitError(
            "sentinel error".to_string(),
        ))),
        CoreCommand::InstallSentinelService,
        tx.clone(),
    );
    drop(tx);
    while let Some(msg) = rx.recv().await {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }
    assert!(!state.is_busy);
    assert!(!state.sentinel_toggle_pending);

    let (tx, mut rx) = mpsc::channel(32);
    state.start_busy(
        BusyOp::RecoverySourceInspect,
        Some("Inspecting".to_string()),
    );
    assert!(state.is_busy);
    tracker.spawn(
        err_backend,
        CoreCommand::InspectRecoverySource {
            source_path: PathBuf::from("/dev/null"),
            unlocked_session_id: None,
        },
        tx,
    );

    let mut saw_redraw = false;
    while let Some(msg) = rx.recv().await {
        if apply_tagged_core_msg(msg, &mut tracker, &mut state) {
            saw_redraw = true;
        }
    }
    assert!(saw_redraw);
    assert!(!state.is_busy, "CoreEvent::Error must clear is_busy");
    assert!(state.busy_label.is_none());

    // 2. Caught panic inside tokio::spawn task still sends Error + Done and clears is_busy
    let panic_backend = Arc::new(ProbeBackend::new(TaskBehavior::PanicNow));
    let (tx2, mut rx2) = mpsc::channel(32);
    state.start_busy(BusyOp::DiskTree, Some("Scanning disk".to_string()));
    assert!(state.is_busy);
    tracker.spawn(
        panic_backend,
        CoreCommand::ScanDisk {
            root: PathBuf::from("/tmp"),
            max_depth: Some(2),
        },
        tx2,
    );

    let mut saw_panic_redraw = false;
    while let Some(msg) = rx2.recv().await {
        if apply_tagged_core_msg(msg, &mut tracker, &mut state) {
            saw_panic_redraw = true;
        }
    }
    assert!(saw_panic_redraw);
    assert!(
        !state.is_busy,
        "task termination after worker panic must clear is_busy"
    );
    assert_eq!(tracker.active_busy_count(), 0);
}

#[test]
fn panic_hook_only_claims_restore_on_owner_thread() {
    let mut guard = TerminalGuard::enter_with(MockTerminalOps, true).expect("enter guard");
    assert!(GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));
    let main_thread_id = std::thread::current().id();

    // A caught panic on a worker thread must NOT disarm the main-thread panic restore
    let worker_handle = std::thread::spawn(move || {
        let res = std::panic::catch_unwind(|| {
            panic!("worker thread panic");
        });
        assert!(res.is_err());
    });
    worker_handle.join().expect("worker join");

    assert!(
        GUARD_PANIC_ACTIVE.load(Ordering::SeqCst),
        "worker thread panic must not clear main-thread GUARD_PANIC_ACTIVE"
    );
    assert!(!claim_panic_restore_for_thread(
        std::thread::spawn(|| std::thread::current().id())
            .join()
            .unwrap()
    ));
    assert!(GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));

    // Suspending clears and resuming re-arms for the owner thread
    guard.suspend().expect("suspend");
    assert!(!GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));
    guard.resume().expect("resume");
    assert!(GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));

    // Main/owner thread panic DOES claim restore once and disarms it
    assert!(claim_panic_restore_for_thread(main_thread_id));
    assert!(!GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));
    assert!(!claim_panic_restore_for_thread(main_thread_id));

    drop(guard);
    assert!(!GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));
}

#[tokio::test]
async fn v0_4_0_all_14_core_event_handlers_populate_state_and_clear_busy() {
    let mock = MockCoreBackend::new();
    let mut cfg = mock.config();
    cfg.virustotal_api_key = Some("vt-test-key".to_string());

    let mut state = AppState::new(mock.profile(), cfg.clone(), mock.paths(), None);
    let root_cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(root_cancel.clone());
    let backend: Arc<dyn CoreBackend> = Arc::new(mock);

    let (cfg_tx, mut cfg_rx) = mpsc::channel(4);
    backend
        .execute(
            CoreCommand::SaveConfig(cfg),
            cfg_tx,
            CancellationToken::new(),
        )
        .await
        .expect("save config on mock");
    while cfg_rx.try_recv().is_ok() {}

    let cmds = vec![
        CoreCommand::GenerateCleanupPlan {
            profile: ScanProfile::Deep,
            deletion_mode: DeletionMode::Trash,
            filter: None,
        },
        CoreCommand::ScanAiModels,
        CoreCommand::ScanAgentStorage,
        CoreCommand::ScanGitHygiene {
            roots: vec![backend.paths().home],
        },
        CoreCommand::ScanDevInfra,
        CoreCommand::AuditPersistence {
            hide_verified_os: true,
        },
        CoreCommand::LookupVirusTotalHash {
            sha256: "b".repeat(64),
        },
        CoreCommand::InspectFileMetadata {
            path: backend.paths().home.join("photo.jpg"),
        },
        CoreCommand::ScrubFileMetadata {
            paths: vec![backend.paths().home.join("photo.jpg")],
            dry_run: true,
        },
        CoreCommand::ScanOsTraces,
        CoreCommand::AuditSecretHygiene { max_files: 200 },
        CoreCommand::FixSshKeyPermissions {
            path: backend.paths().home.join(".ssh/id_ed25519"),
            dry_run: true,
        },
        CoreCommand::AuditPrivacyPermissions,
        CoreCommand::ProbeVolumeSanitization {
            path: backend.paths().home,
        },
    ];

    let (tx, mut rx) = mpsc::channel(128);
    for cmd in cmds {
        tracker.spawn(backend.clone(), cmd, tx.clone());
    }
    drop(tx);
    while let Some(msg) = rx.recv().await {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }

    assert!(!state.is_busy);
    assert!(state.last_cleanup_plan.is_some());
    assert!(state.ai_models.is_some());
    assert!(state.agent_storage.is_some());
    assert!(state.git_hygiene.is_some());
    assert!(state.dev_infra.is_some());
    assert!(state.persistence_audit.is_some());
    assert!(state.last_vt_verdict.is_some());
    assert!(state.last_metadata_report.is_some());
    assert_eq!(state.last_metadata_scrub_results.len(), 1);
    assert!(!state.os_traces.is_empty());
    assert!(state.secret_hygiene.is_some());
    assert!(state.last_ssh_perm_fix.is_some());
    assert!(state.privacy_permissions.is_some());
    assert!(state.last_volume_sanitization.is_some());
    root_cancel.cancel();
}

#[tokio::test]
async fn v0_5_0_all_11_core_event_handlers_populate_state_and_clear_busy() {
    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    let root_cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(root_cancel.clone());
    let backend: Arc<dyn CoreBackend> = Arc::new(mock);

    // 1. Plan first so ApplyUniversalUpgrade can run on it
    let (tx_plan, mut rx_plan) = mpsc::channel(16);
    tracker.spawn(
        backend.clone(),
        CoreCommand::PlanUniversalUpgrade {
            policy_override: None,
        },
        tx_plan,
    );
    while let Some(msg) = rx_plan.recv().await {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }
    let plan = state
        .universal_upgrade_plan
        .clone()
        .expect("UniversalUpgradePlanReady must populate state");

    let ddrescue_dest = tempfile::tempdir().expect("tempdir for ddrescue");
    let cmds = vec![
        CoreCommand::InspectVolumeSpaceBreakdown {
            root: backend.paths().home,
            scanned_bytes: 1_000_000,
            cloud_apparent_bytes: 0,
        },
        CoreCommand::ApplyUniversalUpgrade {
            plan: Box::new(plan),
            dry_run: true,
        },
        CoreCommand::ExportMachineBundle { out_path: None },
        CoreCommand::DiffMachineBundles {
            baseline_path: backend.paths().home.join("baseline.json"),
        },
        CoreCommand::CreateDdrescueImage {
            source_path: backend.paths().home.join("src.img"),
            image_path: ddrescue_dest.path().join("rescue.img"),
            mapfile_path: ddrescue_dest.path().join("rescue.mapfile"),
            options: broomie_core::recovery::DdrescueOptions::default(),
        },
        CoreCommand::SearchLostPartitions {
            source_path: backend.paths().home.join("src.img"),
        },
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: Some(true),
        },
        CoreCommand::SampleDeepSensors,
        CoreCommand::ProfileBootTime,
    ];

    let (tx, mut rx) = mpsc::channel(128);
    for cmd in cmds {
        tracker.spawn(backend.clone(), cmd, tx.clone());
    }
    drop(tx);
    while let Some(msg) = rx.recv().await {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }

    assert!(!state.is_busy);
    assert!(state.volume_space_breakdown.is_some());
    assert!(state.universal_upgrade_result.is_some());
    assert!(state.machine_bundle.is_some());
    assert!(state.machine_bundle_diff.is_some());
    assert!(state.ddrescue_summary.is_some());
    assert!(state.lost_partitions.is_some());
    assert!(state.process_bandwidth.is_some());
    assert!(state.deep_sensors.is_some());
    assert!(state.boot_profile.is_some());
    root_cancel.cancel();
}

#[tokio::test]
async fn structured_error_traceability_records_module_feature_and_detail() {
    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::AppsUpgrades),
    );
    let root_cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(root_cancel.clone());

    // 1. Returned Err(err) captures feature_context and rich DiagnosticEntry detail
    let err_backend = Arc::new(ProbeBackend::new(TaskBehavior::ReturnErr(
        "upstream timeout".to_string(),
    )));
    let (tx, mut rx) = mpsc::channel(16);
    tracker.spawn(
        err_backend,
        CoreCommand::PlanUniversalUpgrade {
            policy_override: None,
        },
        tx,
    );
    while let Some(msg) = rx.recv().await {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }
    let entry = state
        .diagnostic_logs
        .first()
        .expect("structured error must be logged");
    assert_eq!(entry.source, "broomie_analyzer::upgrade");
    assert!(entry.message.contains(
        "[broomie_analyzer::upgrade / Apps / Universal Upgrade -> PlanUniversalUpgrade]"
    ));
    assert!(entry.message.contains("upstream timeout"));
    let detail = entry.detail.as_deref().expect("detail must be populated");
    assert!(detail.contains("module=broomie_analyzer::upgrade"));
    assert!(detail.contains("feature=Apps / Universal Upgrade -> PlanUniversalUpgrade"));
    assert!(detail.contains("tab=AppsUpgrades"));
    assert!(detail.contains("task=PlanUniversalUpgrade"));
    assert!(detail.contains("backend=Standalone"));

    // 2. JoinError (worker panic) also preserves [module / feature] and detail
    let panic_backend = Arc::new(ProbeBackend::new(TaskBehavior::PanicNow));
    let (tx2, mut rx2) = mpsc::channel(16);
    tracker.spawn(panic_backend, CoreCommand::SampleDeepSensors, tx2);
    while let Some(msg) = rx2.recv().await {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }
    let panic_entry = state
        .diagnostic_logs
        .first()
        .expect("panic error must be logged");
    assert_eq!(panic_entry.source, "broomie_monitor::sensors");
    assert!(
        panic_entry
            .message
            .contains("[broomie_monitor::sensors / Monitor / Deep Sensors -> SampleDeepSensors]")
    );
    let p_detail = panic_entry
        .detail
        .as_deref()
        .expect("panic detail must be populated");
    assert!(p_detail.contains("module=broomie_monitor::sensors"));
    assert!(p_detail.contains("task=SampleDeepSensors"));

    root_cancel.cancel();
}

#[test]
fn disk_caching_reuses_fresh_tree_lazily_fetches_large_old_and_invalidates_on_clean() {
    use broomie_core::analyzer::DiskTreeNode;
    use broomie_core::{CleanItemOutcome, CleanSummary, DeletionMode};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Dashboard),
    );
    let home = state.paths.home.clone();

    // 1. Initial Disk entry triggers ScanDisk + ListHiddenSpaceInsights, NOT FindLargeOld
    let eff1 = state.apply_action(Action::SelectTab(TabId::Disk));
    assert!(eff1.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanDisk { root, .. }) if *root == home
    )));
    assert!(
        !eff1
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::FindLargeOld { .. })))
    );

    // Complete ScanDisk + HiddenSpaceInsights
    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "home".to_string(),
        path: home.clone(),
        size_bytes: 2048,
        apparent_bytes: 2048,
        file_count: 1,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "target".to_string(),
            path: home.join("target"),
            size_bytes: 2048,
            apparent_bytes: 2048,
            file_count: 1,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        }],
    }));
    state.apply_event(CoreEvent::HiddenSpaceInsightsReady(Vec::new()));
    assert!(!state.disk_rescan_needed);
    assert_eq!(state.disk_scanned_root.as_deref(), Some(home.as_path()));

    // 2. Navigate away to Dashboard and back to Disk -> cached tree reused (zero ScanDisk!)
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    let eff2 = state.apply_action(Action::SelectTab(TabId::Disk));
    assert!(
        !eff2
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanDisk { .. }))),
        "revisiting Disk when cache is fresh must not emit ScanDisk: {eff2:?}"
    );
    assert!(
        !eff2
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::FindLargeOld { .. })))
    );

    // 3. Switch to LargeOld subview -> lazily triggers FindLargeOld
    let eff3 = state.apply_action(Action::MoveRight);
    assert_eq!(state.disk_subview, DiskSubView::LargeOld);
    assert!(eff3.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::FindLargeOld { root, .. }) if *root == home
    )));
    state.apply_event(CoreEvent::LargeOldReady(Vec::new()));
    assert_eq!(
        state.large_files_scanned_root.as_deref(),
        Some(home.as_path())
    );

    // 4. Explicit Refresh (`r`/`s` -> TriggerScan) always triggers fresh ScanDisk/FindLargeOld
    let eff_refresh = state.apply_action(Action::TriggerScan);
    assert!(
        eff_refresh
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::FindLargeOld { .. })))
    );

    // 5. Live CleanCompleted invalidates cached disk state
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "s-clean".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 1024,
        succeeded_count: 1,
        skipped_count: 0,
        failed_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "sys.tmp".to_string(),
            path: home.join("tmp"),
            size_bytes: 1024,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    assert!(state.disk_rescan_needed);
    assert!(state.large_files_scanned_root.is_none());
}

#[test]
fn collector_basket_ancestor_descendant_dedup_and_breadcrumb_trim() {
    use broomie_core::analyzer::DiskTreeNode;
    use broomie_core::{CleanItemOutcome, CleanSummary, DeletionMode};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Disk),
    );
    let home = state.paths.home.clone();
    let parent = home.join("proj");
    let child = parent.join("target");

    state.collector_basket.add(&child, 2048, true);
    assert_eq!(
        state.basket_path_status(&child),
        BasketPathStatus::StagedDirect
    );
    assert_eq!(
        state.basket_path_status(&parent),
        BasketPathStatus::ContainsStagedDescendants(1)
    );

    // Adding ancestor supersedes staged descendant
    state.collector_basket.add(&parent, 4096, true);
    assert_eq!(
        state.basket_path_status(&parent),
        BasketPathStatus::StagedDirect
    );
    assert_eq!(
        state.basket_path_status(&child),
        BasketPathStatus::CoveredByAncestor
    );

    // Breadcrumb trimmed to deepest existing dir after live basket clean reload
    state.disk_breadcrumb = vec!["proj".to_string(), "deleted-subdir".to_string()];
    state.pending_basket_clean_refresh = true;
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "basket-1".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 4096,
        succeeded_count: 1,
        skipped_count: 0,
        failed_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: format!("basket:{}", parent.display()),
            path: parent.clone(),
            size_bytes: 4096,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    assert!(state.preserve_disk_breadcrumb_on_next_scan);
    let post = take_post_event_commands(&mut state);
    assert!(
        post.iter()
            .any(|c| matches!(c, CoreCommand::ScanDisk { .. }))
    );

    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "home".to_string(),
        path: home,
        size_bytes: 512,
        apparent_bytes: 512,
        file_count: 0,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "proj".to_string(),
            path: parent,
            size_bytes: 512,
            apparent_bytes: 512,
            file_count: 0,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        }],
    }));
    assert_eq!(state.disk_breadcrumb, vec!["proj".to_string()]);
}

#[test]
fn uninstaller_auto_reload_triggers_on_live_completion_but_not_dry_run() {
    use broomie_core::{CleanItemOutcome, CleanSummary, DeletionMode};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::AppsUpgrades),
    );
    state.tools_subview = ToolsSubView::Apps;

    // DryRun must NOT reload apps
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "dry-uninst".to_string(),
        mode: DeletionMode::DryRun,
        freed_bytes: 2048,
        succeeded_count: 1,
        skipped_count: 0,
        failed_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "app.demo".to_string(),
            path: PathBuf::from("/Applications/Demo.app"),
            size_bytes: 2048,
            outcome: "DryRun".to_string(),
            error: None,
        }],
    }));
    assert!(!state.apps_reload_needed);
    assert!(take_post_event_commands(&mut state).is_empty());

    // Live Uninstall completion triggers apps + remnants + orphan reload
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "live-uninst".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 8192,
        succeeded_count: 2,
        skipped_count: 0,
        failed_count: 0,
        outcomes: vec![
            CleanItemOutcome {
                item_id: "app.demo".to_string(),
                path: PathBuf::from("/Applications/Demo.app"),
                size_bytes: 6144,
                outcome: "Trashed".to_string(),
                error: None,
            },
            CleanItemOutcome {
                item_id: "remnant:/tmp/demo".to_string(),
                path: PathBuf::from("/tmp/demo"),
                size_bytes: 2048,
                outcome: "Trashed".to_string(),
                error: None,
            },
        ],
    }));
    assert!(state.apps_reload_needed);
    let post = take_post_event_commands(&mut state);
    assert!(!state.apps_reload_needed);
    assert!(
        post.iter()
            .any(|c| matches!(c, CoreCommand::ListInstalledApps))
    );
    assert!(
        post.iter()
            .any(|c| matches!(c, CoreCommand::FindAppRemnants { .. }))
    );
    assert!(
        post.iter()
            .any(|c| matches!(c, CoreCommand::ScanOrphanedAppData))
    );
}

#[test]
fn logs_clear_watermark_persists_and_filters_historical_origins() {
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};
    use chrono::{Duration as ChronoDuration, Utc};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Dashboard),
    );
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    let now = Utc::now();
    state.diagnostic_logs.push(DiagnosticEntry {
        id: 1,
        timestamp: now - ChronoDuration::minutes(5),
        level: DiagnosticLevel::Error,
        source: "live.test".to_string(),
        message: "Live error".to_string(),
        detail: None,
        origin: DiagnosticOrigin::Live,
    });
    state.diagnostic_logs.push(DiagnosticEntry {
        id: 2,
        timestamp: now - ChronoDuration::minutes(2),
        level: DiagnosticLevel::Warn,
        source: "file.test".to_string(),
        message: "History warning".to_string(),
        detail: None,
        origin: DiagnosticOrigin::PersistedFile,
    });
    assert_eq!(state.diagnostic_origin_counts(), (1, 1));

    // Cycle session origin filter: All -> CurrentSession -> History -> All
    assert_eq!(state.log_session_filter, LogSessionFilter::All);
    assert_eq!(state.filtered_diagnostic_logs().len(), 2);
    state.apply_action(Action::CycleLogSessionFilter);
    assert_eq!(state.log_session_filter, LogSessionFilter::CurrentSession);
    assert_eq!(state.filtered_diagnostic_logs().len(), 1);
    assert_eq!(state.filtered_diagnostic_logs()[0].source, "live.test");
    state.apply_action(Action::CycleLogSessionFilter);
    assert_eq!(state.log_session_filter, LogSessionFilter::History);
    assert_eq!(state.filtered_diagnostic_logs().len(), 1);
    assert_eq!(state.filtered_diagnostic_logs()[0].source, "file.test");
    state.apply_action(Action::CycleLogSessionFilter);
    assert_eq!(state.log_session_filter, LogSessionFilter::All);

    // Clear emits ClearDiagnosticLogs with watermark preventing old PersistedFile logs reappearing
    let eff = state.apply_action(Action::ClearDiagnosticLogs);
    assert!(eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ClearDiagnosticLogs {
            cleared_after: Some(_)
        })
    )));
    assert!(state.diagnostic_logs.is_empty());

    // Old PersistedFile entry older than logs_cleared_after is filtered out cleanly
    state.apply_event(CoreEvent::DiagnosticLogsReady(vec![
        DiagnosticEntry {
            id: 99,
            timestamp: now - ChronoDuration::minutes(10),
            level: DiagnosticLevel::Error,
            source: "stale.history".to_string(),
            message: "Should stay hidden".to_string(),
            detail: None,
            origin: DiagnosticOrigin::PersistedFile,
        },
        DiagnosticEntry {
            id: 100,
            timestamp: Utc::now() + ChronoDuration::seconds(5),
            level: DiagnosticLevel::Warn,
            source: "fresh.history".to_string(),
            message: "After clear".to_string(),
            detail: None,
            origin: DiagnosticOrigin::PersistedFile,
        },
    ]));
    assert_eq!(state.diagnostic_logs.len(), 1);
    assert_eq!(state.diagnostic_logs[0].source, "fresh.history");
}

#[test]
fn part2_cleaner_external_deletion_mode_plan_and_dev_options() {
    use crate::map_key_event;
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Cleaner),
    );
    state.cleaner_subview = CleanerSubView::External;

    // Prompt + ScanExternalVolume dispatch
    state.apply_action(Action::PromptExternalVolumeScan);
    assert!(matches!(
        state.prompt_modal.as_ref().map(|m| &m.action),
        Some(PromptAction::ExternalVolumeScanPath)
    ));
    state.apply_action(Action::InputEvent(KeyEvent::new(
        KeyCode::Char('a'),
        KeyModifiers::NONE,
    )));
    if let Some(m) = &mut state.prompt_modal {
        m.input = tui_input::Input::new("/mnt/usb-ext".to_string());
    }
    let ext_eff = state.apply_action(Action::Confirm);
    assert!(ext_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanExternalVolume { root, .. })
            if root == &PathBuf::from("/mnt/usb-ext")
    )));
    state.apply_event(CoreEvent::ExternalVolumeScanned {
        root: PathBuf::from("/mnt/usb-ext"),
        total_bytes: 2048,
        duration_ms: 4,
        items: vec![CleanItem {
            id: "ext-1".to_string(),
            cleaner_id: "external.junk".to_string(),
            label: "USB Spotlight Index".to_string(),
            path: PathBuf::from("/mnt/usb-ext/.Spotlight-V100"),
            allowed_root: Some(PathBuf::from("/mnt/usb-ext")),
            category: CleanerCategory::System,
            size_bytes: 2048,
            file_count: 1,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
            selected_by_default: true,
        }],
    });
    assert_eq!(state.external_volume_items.len(), 1);
    assert_eq!(state.external_volume_selected_ids.len(), 1);

    // 4-way deletion mode cycle `[T]` / `[M]` preserves `[m]` on Cleaner
    state.cleaner_subview = CleanerSubView::Items;
    assert_eq!(state.cleaner_deletion_mode, DeletionMode::Trash);
    state.apply_action(Action::CycleDeletionMode);
    assert_eq!(state.cleaner_deletion_mode, DeletionMode::Permanent);
    state.apply_action(Action::CycleDeletionMode);
    assert_eq!(state.cleaner_deletion_mode, DeletionMode::Shred);
    state.apply_action(Action::CycleDeletionMode);
    assert_eq!(state.cleaner_deletion_mode, DeletionMode::DryRun);
    state.apply_action(Action::CycleDeletionMode);
    assert_eq!(state.cleaner_deletion_mode, DeletionMode::Trash);

    let key_m_cleaner = map_key_event(
        KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(key_m_cleaner, Action::ToggleShredMode);
    let key_m_upper = map_key_event(
        KeyEvent::new(KeyCode::Char('M'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(key_m_upper, Action::CycleDeletionMode);

    // Plan Dry-Run, JSON Export & Verify + Markdown clean report export
    state.last_cleanup_plan = Some(
        broomie_core::build_cleanup_plan(ScanProfile::Deep, DeletionMode::Trash, Vec::new())
            .expect("build cleanup plan"),
    );
    let dry_eff = state.apply_action(Action::DryRunCleanupPlan);
    assert!(dry_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CleanItems {
            mode: DeletionMode::DryRun,
            ..
        }) | TuiEffect::DispatchCore(CoreCommand::GenerateCleanupPlan {
            deletion_mode: DeletionMode::DryRun,
            ..
        })
    )));
    state.apply_action(Action::PromptExportCleanupPlan);
    assert!(matches!(
        state.prompt_modal.as_ref().map(|m| &m.action),
        Some(PromptAction::ExportCleanupPlanPath)
    ));
    if let Some(m) = &mut state.prompt_modal {
        m.input = tui_input::Input::new("/tmp/test-plan.json".to_string());
    }
    let exp_eff = state.apply_action(Action::Confirm);
    assert!(exp_eff.iter().any(|e| matches!(
        e,
        TuiEffect::ExportCleanupPlanJson(p) if p == &PathBuf::from("/tmp/test-plan.json")
    )));

    state.apply_action(Action::PromptVerifyCleanupPlan);
    if let Some(m) = &mut state.prompt_modal {
        m.input = tui_input::Input::new("/tmp/test-plan.json".to_string());
    }
    let ver_eff = state.apply_action(Action::Confirm);
    assert!(ver_eff.iter().any(|e| matches!(
        e,
        TuiEffect::VerifyCleanupPlanJson(p) if p == &PathBuf::from("/tmp/test-plan.json")
    )));

    // Dev Caches options: idle days, include recent, cargo sweep, Markdown export
    state.active_tab = TabId::DevCaches;
    state.dev_subview = DevSubView::Caches;
    assert_eq!(state.cleaner_idle_days_override, None);
    state.apply_action(Action::CycleIdleDaysPreset);
    assert!(state.cleaner_idle_days_override.is_some());
    let before_recent = state.include_recent_projects;
    state.apply_action(Action::ToggleIncludeRecentProjects);
    assert_ne!(state.include_recent_projects, before_recent);
    assert_eq!(state.cargo_sweep_option, CargoSweepOption::Off);
    state.apply_action(Action::CycleCargoSweepOption);
    assert_eq!(state.cargo_sweep_option, CargoSweepOption::Days14);
    state.apply_action(Action::ExportCleanReportMarkdown);
    if let Some(m) = &mut state.prompt_modal {
        m.input = tui_input::Input::new("/tmp/broomie-report.md".to_string());
    }
    let md_eff = state.apply_action(Action::Confirm);
    assert!(md_eff.iter().any(|e| matches!(
        e,
        TuiEffect::ExportCleanReportMarkdown(p) if p == &PathBuf::from("/tmp/broomie-report.md")
    )));
}

#[test]
fn part2_tools_apps_review_orphans_extensions_upgrades_hygiene_settings_and_perms() {
    use broomie_core::analyzer::{
        AppRemnant, AppSource, BrowserExtensionInfo, InstalledApp, OrphanedAppEntry,
        RemnantConfidence, RemnantKind, UniversalUpgradeCandidate, UpgradeDecision, UpgradePlan,
        UpgradePlanItem, UpgradePolicy,
    };

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::AppsUpgrades),
    );
    state.tools_subview = ToolsSubView::Apps;
    state.installed_apps = vec![InstalledApp {
        name: "DemoTool".to_string(),
        identifier: "com.demo.tool".to_string(),
        version: Some("1.0".to_string()),
        install_path: None,
        estimated_size_bytes: Some(4096),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    }];

    // OpenUninstallReview triggers ScanAppLeftovers & populates leftover checklist
    let rev_eff = state.apply_action(Action::OpenUninstallReview);
    assert!(state.uninstall_review.is_some());
    assert!(rev_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanAppLeftovers { app_identifier })
            if app_identifier == "com.demo.tool"
    )));
    state.apply_event(CoreEvent::AppLeftoversReady {
        app_identifier: "com.demo.tool".to_string(),
        remnants: vec![AppRemnant {
            app_name: "DemoTool".to_string(),
            path: PathBuf::from("/tmp/demo-cache"),
            kind: RemnantKind::Cache,
            size_bytes: 512,
        }],
    });
    let review = state.uninstall_review.as_ref().expect("review state");
    assert!(!review.scanning);
    assert_eq!(review.leftovers.len(), 1);
    assert!(review.leftovers[0].selected);
    state.apply_action(Action::ToggleSelect);
    assert!(!state.uninstall_review.as_ref().expect("review").leftovers[0].selected);
    state.apply_action(Action::Cancel);

    // Orphans subview filters & selection
    state.tools_subview = ToolsSubView::Orphans;
    state.orphaned_app_data = vec![
        OrphanedAppEntry {
            id: "o1".to_string(),
            app_guess: "GhostApp".to_string(),
            path: PathBuf::from("/tmp/ghost"),
            size_bytes: 1024,
            kind: RemnantKind::Cache,
            confidence: RemnantConfidence::High,
            reason: "No app installed".to_string(),
            selected_by_default: true,
        },
        OrphanedAppEntry {
            id: "o2".to_string(),
            app_guess: "MaybeApp".to_string(),
            path: PathBuf::from("/tmp/maybe"),
            size_bytes: 256,
            kind: RemnantKind::Config,
            confidence: RemnantConfidence::Low,
            reason: "Short match".to_string(),
            selected_by_default: false,
        },
    ];
    assert_eq!(state.filtered_orphaned_app_data().len(), 2);
    state.apply_action(Action::CycleOrphanConfidenceFilter);
    assert_eq!(state.orphan_confidence_filter, OrphanConfidenceFilter::High);
    assert_eq!(state.filtered_orphaned_app_data().len(), 1);

    // Extensions subview Risky / Disabled filter
    state.tools_subview = ToolsSubView::Extensions;
    state.browser_extensions = vec![BrowserExtensionInfo {
        browser: "Chrome".to_string(),
        profile: "Default".to_string(),
        id: "ext-1".to_string(),
        name: "SafeExt".to_string(),
        version: "1.0".to_string(),
        description: None,
        path: PathBuf::from("/tmp/ext-1"),
        permissions: Vec::new(),
        host_permissions: Vec::new(),
        risk_flags: vec!["<all_urls>".to_string()],
        size_bytes: 128,
        enabled: Some(true),
    }];
    state.apply_action(Action::CycleExtensionFilter);
    assert_eq!(state.extension_filter, ExtensionFilter::RiskyOnly);
    assert_eq!(state.filtered_browser_extensions().len(), 1);

    // Upgrades: Dry-Run, Manager Filter, Pinning, Machine Bundle Diff
    state.tools_subview = ToolsSubView::Upgrades;
    state.universal_upgrade_plan = Some(UpgradePlan {
        generated_at: chrono::Utc::now(),
        items: vec![UpgradePlanItem {
            candidate: UniversalUpgradeCandidate {
                manager: "cargo".to_string(),
                name: "ripgrep".to_string(),
                current_version: "14.0.0".to_string(),
                latest_version: "14.1.0".to_string(),
                update_command: "cargo install ripgrep".to_string(),
                argv: Vec::new(),
                released_at: None,
                release_notes_url: None,
                requires_elevation: false,
                semver_bucket: Default::default(),
            },
            decision: UpgradeDecision::Ready,
        }],
        checked_managers: vec!["cargo".to_string()],
        policy: UpgradePolicy::default(),
        ready_count: 1,
        skipped_pinned_count: 0,
        skipped_cooldown_count: 0,
        manual_only_count: 0,
    });
    state.apply_action(Action::ToggleUpgradeDryRun);
    assert!(state.upgrade_dry_run);
    state.apply_action(Action::TogglePinSelectedPackage);
    assert!(
        state
            .config
            .pinned_packages
            .iter()
            .any(|p| p == "cargo:ripgrep")
    );
    state.apply_action(Action::CycleUpgradeManagerFilter);
    assert_eq!(state.upgrade_manager_filter, UpgradeManagerFilter::Os);
    assert_eq!(state.filtered_upgrade_items().len(), 0);
    state.apply_action(Action::CycleUpgradeManagerFilter);
    assert_eq!(state.upgrade_manager_filter, UpgradeManagerFilter::Dev);
    assert_eq!(state.filtered_upgrade_items().len(), 1);

    state.apply_action(Action::PromptDiffMachineBundles);
    if let Some(m) = &mut state.prompt_modal {
        m.input = tui_input::Input::new("/tmp/baseline-bundle.json".to_string());
    }
    let diff_eff = state.apply_action(Action::Confirm);
    assert!(diff_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::DiffMachineBundles { baseline_path, .. })
            if baseline_path == &PathBuf::from("/tmp/baseline-bundle.json")
    )));

    // Auto-Hygiene + macOS gating
    state.tools_subview = ToolsSubView::Optimize;
    let hyg_eff = state.apply_action(Action::RunHygieneProfile { dry_run: true });
    assert!(hyg_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RunHygieneProfile { dry_run: true, .. })
    )));
    let timer_eff = state.apply_action(Action::ToggleHygieneTimer);
    assert!(timer_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
            profile_name,
            enabled: true,
            ..
        }) if profile_name == "daily-safe"
    )));
    let macos_eff = state.apply_action(Action::ToggleTouchId { dry_run: true });
    if matches!(
        state.profile.os,
        broomie_core::platform::OsKind::MacOs { .. }
    ) {
        assert!(macos_eff.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::SetTouchId { dry_run: true, .. })
        )));
    } else {
        assert!(macos_eff.is_empty());
    }

    // Expanded Settings (38 across 4 collapsible groups) + Permissions subview
    assert_eq!(SETTINGS_COUNT, 38);
    state.active_tab = TabId::SystemSettings;
    state.tools_subview = ToolsSubView::Settings;
    state.expand_and_select_setting(32);
    let d_eff = state.apply_action(Action::EnterItem);
    assert!(
        d_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::RefreshDaemonJobs))
    );
    state.expand_and_select_setting(33);
    assert_eq!(
        state.config.elevation_preference,
        broomie_core::ElevationPreference::Auto
    );
    let elev_pref_eff = state.apply_action(Action::EnterItem);
    assert_eq!(
        state.config.elevation_preference,
        broomie_core::ElevationPreference::InAppPassword
    );
    assert!(state.config_dirty);
    assert!(
        elev_pref_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::ProbePasswordlessElevation { .. }))
    );
    state.apply_action(Action::EnterItem);
    assert_eq!(
        state.config.elevation_preference,
        broomie_core::ElevationPreference::NativePrompt
    );
    state.apply_action(Action::EnterItem);
    assert_eq!(
        state.config.elevation_preference,
        broomie_core::ElevationPreference::Auto
    );
    state.tools_subview = ToolsSubView::Permissions;
    let p_eff = state.apply_action(Action::EnterItem);
    assert!(
        p_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::GrantSystemPermission(_)))
    );
}

#[test]
fn part2_disk_agents_monitor_radar_and_recovery_full_parity() {
    use broomie_core::monitor::TopProcessEntry;
    use broomie_core::recovery::{
        ConflictPolicy, Recoverability, RecoveryCandidate, RecoveryTier, RecoveryTimestamps,
        ValidationLevel,
    };
    use broomie_core::storage::VaultEntryRecord;
    use chrono::Utc;

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Disk),
    );

    // Disk custom root, Large age filter, Media hamming/video, Snapshot label/delete
    state.apply_action(Action::PromptDiskRoot);
    if let Some(m) = &mut state.prompt_modal {
        m.input = tui_input::Input::new("/tmp/custom-disk-root".to_string());
    }
    let root_eff = state.apply_action(Action::Confirm);
    assert_eq!(state.disk_root, PathBuf::from("/tmp/custom-disk-root"));
    assert!(root_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanDisk { root, .. })
            if root == &PathBuf::from("/tmp/custom-disk-root")
    )));
    state.apply_action(Action::CycleLargeAgeFilter);
    assert_eq!(state.large_age_filter, LargeAgeFilter::Days30);
    state.apply_action(Action::CycleMediaHammingDistance);
    assert!(state.media_hamming_distance != 8);
    state.apply_action(Action::ToggleMediaIncludeVideo);
    assert!(state.media_include_video);
    state
        .disk_snapshots
        .push(broomie_core::storage::DiskSnapshotSummary {
            id: "snap-del".to_string(),
            captured_at_ms: 1_700_000_000_000,
            root_path: "/tmp".to_string(),
            label: Some("before".to_string()),
            total_bytes: 1024,
            file_count: 1,
            dir_count: 1,
        });
    state.disk_subview = DiskSubView::Insights;
    state.apply_action(Action::DeleteSelectedDiskSnapshot);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::DeleteDiskSnapshot { id, .. }) if id == "snap-del"
    ));
    let del_eff = state.apply_action(Action::Confirm);
    assert!(del_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::DeleteDiskSnapshot { id }) if id == "snap-del"
    )));

    // Agents Dry-Run Reap + 41-Agent Catalog
    state.active_tab = TabId::Agents;
    let reap_eff = state.apply_action(Action::ReapAllOrphansDryRun);
    assert!(reap_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ReapAgents { dry_run: true, .. })
    )));
    state.apply_action(Action::ToggleAgentsCatalog);
    assert!(state.agents_catalog_open);
    assert_eq!(state.filtered_agent_catalog().len(), 41);

    // Monitor Net TX sparkline history & JunkRadar RadarTimerStatus
    state.apply_event(CoreEvent::ResourceTick(Box::new(
        broomie_core::monitor::ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 12.0,
            cpu_per_core: vec![12.0],
            mem_used_bytes: 1024,
            mem_total_bytes: 4096,
            mem_available_bytes: 3072,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            load_avg: [0.5, 0.4, 0.3],
            net_rx_bytes_per_sec: 1234.0,
            net_tx_bytes_per_sec: 6144.0,
            net_total_rx_bytes: 0,
            net_total_tx_bytes: 0,
            disks: Vec::new(),
            top_processes: Vec::<TopProcessEntry>::new(),
            process_energy: Vec::new(),
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
        },
    )));
    assert_eq!(state.net_tx_history.last().copied(), Some(6));

    state.agents_subview = AgentsSubView::JunkRadar;
    state.radar_subview = RadarSubView::Audit;
    let radar_eff = state.apply_action(Action::SelectTab(TabId::Agents));
    assert!(
        radar_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::RadarTimerStatus)))
    );
    state.apply_action(Action::CycleAuditModeFilter);
    assert_eq!(state.audit_mode_filter, AuditModeFilter::DryRun);
    state.apply_action(Action::CycleAuditOutcomeFilter);
    assert_eq!(state.audit_outcome_filter, AuditOutcomeFilter::Succeeded);

    // Recovery: Vault protect + dest override, DeepScan filters + policy + dry-run, Hex inspect
    state.active_tab = TabId::Recovery;
    state.recovery_subview = RecoverySubView::Vault;
    state.vault_entries.push(VaultEntryRecord {
        id: "v1".to_string(),
        original_path: "/tmp/orig.txt".to_string(),
        vault_path: "/tmp/vault/orig.txt".to_string(),
        watched_root: "/tmp".to_string(),
        size_bytes: 64,
        blake3_hex: "00".repeat(32),
        created_at: Utc::now(),
        expires_at: Utc::now(),
        used_cow_clone: true,
    });
    state.apply_action(Action::PromptVaultProtectFile);
    if let Some(m) = &mut state.prompt_modal {
        m.input = tui_input::Input::new("/tmp/secret-keep.txt".to_string());
    }
    let prot_eff = state.apply_action(Action::Confirm);
    assert!(prot_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ProtectFileInVault { path, .. })
            if path == &PathBuf::from("/tmp/secret-keep.txt")
    )));
    state.apply_action(Action::PromptVaultRestoreDest);
    if let Some(m) = &mut state.prompt_modal {
        m.input = tui_input::Input::new("/tmp/restored-alt.txt".to_string());
    }
    let rest_eff = state.apply_action(Action::Confirm);
    assert!(rest_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RestoreVaultEntry {
            dest_override: Some(p),
            ..
        }) if p == &PathBuf::from("/tmp/restored-alt.txt")
    )));

    state.recovery_subview = RecoverySubView::DeepScan;
    state.recovery_candidates = vec![RecoveryCandidate {
        id: 1,
        tier: RecoveryTier::RawCarving,
        kind: "png".to_string(),
        category: broomie_core::recovery::MediaCategory::Image,
        extension: "png".to_string(),
        original_name: Some("pic.png".to_string()),
        virtual_path: None,
        offset: 0,
        extents: Vec::new(),
        size_bytes: 512,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::High,
        timestamps: RecoveryTimestamps::default(),
        resident_data: None,
    }];
    state.apply_action(Action::RecoveryToggleConflictPolicy);
    assert_eq!(state.recovery_conflict_policy, ConflictPolicy::Skip);
    state.apply_action(Action::RecoveryToggleDryRun);
    assert!(state.recovery_dry_run);
    state.apply_action(Action::RecoveryCycleRecoverabilityFilter);
    assert_eq!(
        state.recovery_recoverability_filter,
        RecoverabilityFilter::HighOnly
    );
    assert_eq!(state.filtered_recovery_candidates().len(), 1);

    state.recovery_subview = RecoverySubView::SessionsImaging;
    state.recovery_scan_source_path = Some(PathBuf::from("/tmp/disk.img"));
    let hex_eff = state.apply_action(Action::RecoveryHexStep(1));
    assert!(hex_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ReadRecoverySourceHex {
            offset: 512,
            length: 512,
            ..
        })
    )));
}

#[test]
fn pass1_confirm_modal_copy_matches_deletion_mode_across_tabs_and_languages() {
    use broomie_core::ScanSummary;
    use broomie_core::analyzer::{DuplicateGroup, DuplicateReport, LargeFileEntry};
    use broomie_core::cleaners::privacy::{OsTraceEntry, OsTraceKind};
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Cleaner),
    );
    state.scan_summary = Some(ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![
            CleanItem {
                id: "sys.cache".to_string(),
                cleaner_id: "sys".to_string(),
                label: "System Cache".to_string(),
                path: PathBuf::from("/tmp/sys-cache"),
                allowed_root: Some(PathBuf::from("/tmp")),
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                size_bytes: 1024,
                file_count: 1,
                selected_by_default: true,
                method: CleanMethod::FileDelete,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
            CleanItem {
                id: "dev.cargo".to_string(),
                cleaner_id: "dev".to_string(),
                label: "Cargo Target".to_string(),
                path: PathBuf::from("/tmp/cargo-target"),
                allowed_root: Some(PathBuf::from("/tmp")),
                category: CleanerCategory::DevProject,
                risk: RiskLevel::Safe,
                size_bytes: 2048,
                file_count: 2,
                selected_by_default: true,
                method: CleanMethod::FileDelete,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
        ],
        total_bytes: 3072,
        selected_bytes: 3072,
        duration_ms: 1,
    });
    state.selected_item_ids.insert("sys.cache".to_string());
    state.selected_item_ids.insert("dev.cargo".to_string());

    let big_path = PathBuf::from("/tmp/big.iso");
    state.large_files = vec![LargeFileEntry {
        path: big_path.clone(),
        size_bytes: 4096,
        age_days: 30,
        modified_at: Utc::now(),
    }];
    state.selected_large_paths.insert(big_path);

    let dup_keep = PathBuf::from("/tmp/dup1.bin");
    let dup_del = PathBuf::from("/tmp/dup2.bin");
    state.duplicates = Some(DuplicateReport {
        scanned_files: 2,
        groups: vec![DuplicateGroup {
            hash_hex: "aa".repeat(32),
            file_size: 1024,
            paths: vec![dup_keep, dup_del.clone()],
            wasted_bytes: 1024,
        }],
        total_wasted_bytes: 1024,
    });
    state.selected_dupe_paths.insert(dup_del);

    let _tmp = tempfile::tempdir().expect("tempdir");
    let recent_xbel = _tmp.path().join("recent.xbel");
    std::fs::write(&recent_xbel, b"<xbel/>").expect("write xbel");

    state
        .collector_basket
        .add(PathBuf::from("/tmp/basket-file"), 512, false);
    state.os_traces = vec![OsTraceEntry {
        id: "os.recent".to_string(),
        kind: OsTraceKind::RecentFilesXbel,
        name: "Recent Docs".to_string(),
        path: recent_xbel,
        size_bytes: 256,
        safe_to_clean: true,
        note: "Recent".to_string(),
    }];
    state.selected_os_trace_ids.insert("os.recent".to_string());

    let modes = [
        (DeletionMode::Trash, "to Trash", "vào Thùng rác"),
        (
            DeletionMode::Permanent,
            "PERMANENTLY DELETE",
            "XÓA VĨNH VIỄN",
        ),
        (DeletionMode::Shred, "SHRED", "HỦY AN TOÀN"),
        (DeletionMode::DryRun, "[Dry-Run]", "[Chạy thử]"),
    ];

    for (mode, en_needle, vi_needle) in modes {
        state.cleaner_deletion_mode = mode;
        state.dev_deletion_mode = mode;
        for (tab, cleaner_sub, disk_sub) in [
            (TabId::Cleaner, CleanerSubView::Items, DiskSubView::Tree),
            (TabId::Cleaner, CleanerSubView::OsTraces, DiskSubView::Tree),
            (TabId::DevCaches, CleanerSubView::Items, DiskSubView::Tree),
            (TabId::Disk, CleanerSubView::Items, DiskSubView::LargeOld),
            (TabId::Disk, CleanerSubView::Items, DiskSubView::Duplicates),
            (TabId::Disk, CleanerSubView::Items, DiskSubView::Basket),
        ] {
            state.active_tab = tab;
            state.cleaner_subview = cleaner_sub;
            state.disk_subview = disk_sub;

            for (lang, needle) in [(Language::En, en_needle), (Language::Vi, vi_needle)] {
                state.language = lang;
                state.confirm_modal = None;
                state.apply_action(Action::TriggerClean);
                let modal = state
                    .confirm_modal
                    .as_ref()
                    .expect("TriggerClean should open confirm modal");
                if tab == TabId::DevCaches && mode == DeletionMode::Permanent {
                    let dev_needle = match lang {
                        Language::En => "Permanently delete",
                        Language::Vi => "Xóa vĩnh viễn",
                    };
                    assert!(
                        modal.message.contains(dev_needle),
                        "DevCaches permanent modal missing `{dev_needle}` in:\n{}",
                        modal.message
                    );
                    assert!(
                        !modal
                            .message
                            .contains(broomie_i18n::tr(lang, "delete_mode.danger_warning")),
                        "DevCaches permanent modal should not show personal-data danger warning:\n{}",
                        modal.message
                    );
                    continue;
                }
                assert!(
                    modal.message.contains(needle),
                    "mode={mode:?} tab={tab:?} cleaner_sub={cleaner_sub:?} disk_sub={disk_sub:?} lang={lang:?} missing `{needle}` in:\n{}",
                    modal.message
                );
                if mode == DeletionMode::Shred {
                    assert!(
                        modal
                            .message
                            .contains(broomie_i18n::tr(lang, "privacy.nist_ssd_note")),
                        "Shred modal missing NIST warning in lang={lang:?}: {}",
                        modal.message
                    );
                }
                if mode == DeletionMode::Permanent {
                    assert!(
                        modal
                            .message
                            .contains(broomie_i18n::tr(lang, "delete_mode.danger_warning")),
                        "Permanent modal missing danger warning in lang={lang:?}: {}",
                        modal.message
                    );
                }
            }
        }
    }
}

#[test]
fn pass1_basket_enter_removes_focused_item_and_system_app_locks_remnants_only() {
    use broomie_core::analyzer::{AppRemnant, AppSource, InstalledApp, RemnantKind};

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Disk),
    );
    state.disk_subview = DiskSubView::Basket;
    let first = PathBuf::from("/tmp/basket-1");
    let second = PathBuf::from("/tmp/basket-2");
    state.collector_basket.add(first.clone(), 100, false);
    state.collector_basket.add(second.clone(), 200, false);
    state.disk_basket_selected = 0;

    // Enter removes focused item without opening Clean modal; `B` opens CleanCollectorBasket.
    state.apply_action(Action::EnterItem);
    assert!(state.confirm_modal.is_none());
    assert_eq!(state.collector_basket.len(), 1);
    assert_eq!(state.collector_basket.items()[0].path, second);

    state.apply_action(Action::BasketConfirmClean);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanCollectorBasket { items }) if items.len() == 1
    ));
    state.confirm_modal = None;

    // System app forces uninstall_remnants_only = true and resists toggling off.
    state.uninstall_remnants_only = false;
    let safari = InstalledApp {
        name: "Safari".to_string(),
        identifier: "com.apple.Safari".to_string(),
        version: Some("18.0".to_string()),
        install_path: Some(PathBuf::from("/System/Applications/Safari.app")),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    let remnant = AppRemnant {
        app_name: "Safari".to_string(),
        path: PathBuf::from("/tmp/safari-cache"),
        size_bytes: 512,
        kind: RemnantKind::Cache,
    };
    state.open_uninstall_review(safari, &[remnant]);
    assert!(state.uninstall_remnants_only);
    assert!(
        state
            .uninstall_review
            .as_ref()
            .is_some_and(|r| r.is_system_app)
    );

    state.apply_action(Action::ToggleUninstallRemnantsOnly);
    assert!(
        state.uninstall_remnants_only,
        "system app must keep remnants_only locked true"
    );

    let fx = state.apply_action(Action::Confirm);
    assert!(fx.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::UninstallApp {
            remnants_only: true,
            ..
        })
    )));
}

#[test]
fn pass1_vi_prompts_and_mini_hud_hints_match_bindings() {
    use crate::components::mini_hud::footer_hints_for_state;

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Disk),
    );
    state.disk_subview = DiskSubView::Basket;
    let basket_hints = footer_hints_for_state(&state);
    assert!(
        basket_hints
            .iter()
            .any(|(k, v)| *k == "X" && *v == "key.clear")
    );
    assert!(!basket_hints.iter().any(|(k, _)| *k == "x"));

    state.disk_subview = DiskSubView::Insights;
    let insight_hints = footer_hints_for_state(&state);
    assert!(insight_hints.iter().any(|(k, _)| *k == "n/N"));
    assert!(insight_hints.iter().any(|(k, _)| *k == "D/g"));
    assert!(insight_hints.iter().any(|(k, _)| *k == "x"));
    assert!(insight_hints.iter().any(|(k, _)| *k == "E"));

    // Vietnamese Settings prompt and Recovery prompt localization
    state.language = Language::Vi;
    state.active_tab = TabId::SystemSettings;
    state.tools_subview = ToolsSubView::Settings;
    state.expand_and_select_setting(15);
    state.apply_action(Action::EnterItem);
    let modal = state.prompt_modal.take().expect("vault quota prompt");
    assert!(modal.title.contains("Dung lượng tối đa Vault"));

    state.active_tab = TabId::Recovery;
    state.recovery_subview = RecoverySubView::SessionsImaging;
    state.recovery_scan_source_path = Some(PathBuf::from("/tmp/disk.img"));
    state.apply_action(Action::RecoveryPromptHexOffset);
    let hex_modal = state.prompt_modal.take().expect("hex offset prompt");
    assert!(hex_modal.title.contains("Kiểm tra Offset Sector Hex"));
}

#[test]
fn diagnostic_report_redacts_secrets_tokens_and_home_paths_for_single_and_multi() {
    use broomie_core::platform::{LinuxDistro, OsKind, PrivilegeLevel};
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};

    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Omarchy),
        arch: "x86_64".to_string(),
        hostname: "dev-host".to_string(),
        is_wsl: true,
        is_container: false,
        desktop_env: Some("Hyprland".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };

    let live_entry = DiagnosticEntry {
        id: 10,
        timestamp: Utc::now(),
        level: DiagnosticLevel::Error,
        source: "broomie_core::safety".to_string(),
        message: "Failed reading /Users/alice/Secret/file.txt and C:\\Users\\Alice\\token.txt"
            .to_string(),
        detail: Some(
            concat!(
                "path=/home/bob/.config/secret\n",
                "c:/users/Bob_01/AppData/Local/app\n",
                "password=hunter2\n",
                "token=tok_secret\n",
                "api_key=vt123\n",
                "ghp_1234567890abcdef\n",
                "sk-proj1234567890abcdef\n",
                "xoxb-1234567890\n",
                "Authorization: Bearer topsecret\n",
                "proxy=https://alice:toppass@proxy.internal:8080/api\n",
                "disk-0 status ok\n",
                "errno=EACCES\n",
                "repo=https://github.com/era-oss/broomie"
            )
            .to_string(),
        ),
        origin: DiagnosticOrigin::Live,
    };

    let single =
        super::diagnostics_report::format_selected_diagnostic_report(&live_entry, &profile);
    assert!(single.starts_with("## Broomie Diagnostic Report\n"));
    assert!(single.contains(&format!(
        "- **Broomie Version**: {}",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(single.contains("- **Session**: Current session"));
    assert!(single.contains("- **OS / Arch**: Linux (Omarchy) / x86_64 [WSL]"));
    assert!(single.contains("- **Privilege**: User"));
    assert!(single.contains(&live_entry.timestamp.to_rfc3339()));
    assert!(single.contains("- **Severity**: ERROR"));
    assert!(single.contains("- **Source**: `broomie_core::safety`"));
    assert!(single.contains("### Message"));
    assert!(single.contains("### Details"));
    assert!(!single.contains("alice"));
    assert!(!single.contains("Alice"));
    assert!(!single.contains("bob"));
    assert!(!single.contains("Bob_01"));
    assert!(!single.contains("hunter2"));
    assert!(!single.contains("tok_secret"));
    assert!(!single.contains("vt123"));
    assert!(!single.contains("ghp_1234567890abcdef"));
    assert!(!single.contains("sk-proj1234567890abcdef"));
    assert!(!single.contains("xoxb-1234567890"));
    assert!(!single.contains("topsecret"));
    assert!(!single.contains("toppass"));
    assert!(single.contains("/Users/<user>/Secret/file.txt"));
    assert!(single.contains("C:\\Users\\<user>\\token.txt"));
    assert!(single.contains("/home/<user>/.config/secret"));
    assert!(single.contains("c:/users/<user>/AppData/Local/app"));
    assert!(single.contains("[REDACTED SECRET LINE]"));
    assert!(single.contains("disk-0 status ok"));
    assert!(single.contains("errno=EACCES"));
    assert!(single.contains("https://github.com/era-oss/broomie"));

    let persisted_entry = DiagnosticEntry {
        id: 11,
        timestamp: Utc::now() - chrono::Duration::minutes(3),
        level: DiagnosticLevel::Warn,
        source: "broomie_cleaners::brew".to_string(),
        message: "brew cleanup warning on /home/charlie/cache".to_string(),
        detail: None,
        origin: DiagnosticOrigin::PersistedFile,
    };

    let persisted_single =
        super::diagnostics_report::format_selected_diagnostic_report(&persisted_entry, &profile);
    assert!(persisted_single.contains(&format!(
        "- **Broomie Version**: {} (current app; entry loaded from persisted broomie.log)",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(persisted_single.contains("- **Origin**: Persisted broomie.log (previous session)"));
    assert!(!persisted_single.contains("charlie"));
    assert!(persisted_single.contains("/home/<user>/cache"));
    assert!(!persisted_single.contains("### Details"));

    let entries = [&live_entry, &persisted_entry];
    let multi = super::diagnostics_report::format_filtered_diagnostic_report(
        &entries,
        &profile,
        LogFilter::All,
        LogSessionFilter::All,
        "token=searchsecret /Users/dana",
    );
    assert!(multi.starts_with("## Broomie Diagnostic Report (2 entries)\n"));
    assert!(multi.contains("- **Session**: 1 current session, 1 persisted broomie.log"));
    assert!(multi.contains("- **Entries**: 2"));
    assert!(multi.contains("### Entry 1 — [ERROR] `broomie_core::safety`"));
    assert!(multi.contains("### Entry 2 — [WARN] `broomie_cleaners::brew`"));
    assert!(multi.contains("- **Session**: Current session"));
    assert!(multi.contains("- **Origin**: Persisted broomie.log (previous session)"));
    assert!(!multi.contains("searchsecret"));
    assert!(!multi.contains("dana"));
    assert!(!multi.contains("alice"));
    assert!(!multi.contains("charlie"));
}

#[test]
fn clipboard_platform_candidates_and_fallback_chain_without_host_mutation() {
    use super::clipboard::{
        ClipboardEnv, ClipboardPlatform, ClipboardTool, clipboard_tool_candidates,
        copy_with_runners,
    };

    let headless_env = ClipboardEnv::default();
    assert!(clipboard_tool_candidates(ClipboardPlatform::Linux, &headless_env).is_empty());

    let wayland_env = ClipboardEnv {
        wayland_display: Some("wayland-0".to_string()),
        display: None,
        has_utf8_locale: true,
    };
    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::Linux, &wayland_env),
        vec![ClipboardTool::WlCopy]
    );

    let xwayland_env = ClipboardEnv {
        wayland_display: Some("wayland-0".to_string()),
        display: Some(":0".to_string()),
        has_utf8_locale: true,
    };
    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::Linux, &xwayland_env),
        vec![
            ClipboardTool::WlCopy,
            ClipboardTool::Xclip,
            ClipboardTool::Xsel
        ]
    );

    let x11_env = ClipboardEnv {
        wayland_display: None,
        display: Some(":0".to_string()),
        has_utf8_locale: true,
    };
    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::Linux, &x11_env),
        vec![ClipboardTool::Xclip, ClipboardTool::Xsel]
    );

    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::MacOs, &headless_env),
        vec![ClipboardTool::Pbcopy]
    );
    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::Windows, &headless_env),
        vec![ClipboardTool::PowerShell, ClipboardTool::Clip]
    );

    use std::cell::{Cell, RefCell};

    // Headless Linux returns clear error without invoking tools or arboard.
    let called_any = Cell::new(false);
    let headless_res = copy_with_runners(
        ClipboardPlatform::Linux,
        &headless_env,
        "report",
        |_, _| {
            called_any.set(true);
            Ok(())
        },
        |_| {
            called_any.set(true);
            Ok(())
        },
    );
    assert!(headless_res.is_err());
    assert!(!called_any.get());

    // XWayland falls back wl-copy -> xclip -> succeeds without touching arboard.
    let trace: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let fallback_ok = copy_with_runners(
        ClipboardPlatform::Linux,
        &xwayland_env,
        "report",
        |tool, _| {
            trace.borrow_mut().push(tool.name());
            if tool == ClipboardTool::WlCopy {
                Err(TuiError::Clipboard("wl-copy missing".into()))
            } else {
                Ok(())
            }
        },
        |_| {
            trace.borrow_mut().push("arboard");
            Ok(())
        },
    );
    assert!(fallback_ok.is_ok());
    assert_eq!(*trace.borrow(), vec!["wl-copy", "xclip"]);

    // When all CLI tools fail on Linux, arboard fallback is tried.
    let trace_arboard: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let arboard_ok = copy_with_runners(
        ClipboardPlatform::Linux,
        &x11_env,
        "report",
        |tool, _| {
            trace_arboard.borrow_mut().push(tool.name());
            Err(TuiError::Clipboard("not installed".into()))
        },
        |_| {
            trace_arboard.borrow_mut().push("arboard");
            Ok(())
        },
    );
    assert!(arboard_ok.is_ok());
    assert_eq!(*trace_arboard.borrow(), vec!["xclip", "xsel", "arboard"]);

    // When all backends fail on macOS, informative error combines failures.
    let mac_trace: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let mac_err = copy_with_runners(
        ClipboardPlatform::MacOs,
        &headless_env,
        "report",
        |tool, _| {
            mac_trace.borrow_mut().push(tool.name());
            Err(TuiError::Clipboard("pbcopy failed".into()))
        },
        |_| {
            mac_trace.borrow_mut().push("arboard");
            Err(TuiError::Clipboard("pasteboard unavailable".into()))
        },
    );
    assert_eq!(*mac_trace.borrow(), vec!["pbcopy", "arboard"]);
    let Err(err) = mac_err else {
        panic!("expected macOS failure when both backends fail");
    };
    assert!(err.to_string().contains("pbcopy failed"));
    assert!(err.to_string().contains("pasteboard unavailable"));

    // Windows tries arboard first, then PowerShell, then clip.
    let win_trace: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let win_ok = copy_with_runners(
        ClipboardPlatform::Windows,
        &headless_env,
        "report",
        |tool, _| {
            win_trace.borrow_mut().push(tool.name());
            if tool == ClipboardTool::PowerShell {
                Err(TuiError::Clipboard("ps blocked".into()))
            } else {
                Ok(())
            }
        },
        |_| {
            win_trace.borrow_mut().push("arboard");
            Err(TuiError::Clipboard("win32 clipboard busy".into()))
        },
    );
    assert!(win_ok.is_ok());
    assert_eq!(*win_trace.borrow(), vec!["arboard", "powershell", "clip"]);
}

#[tokio::test]
async fn persistent_clipboard_worker_uses_injected_writer_and_updates_state() {
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};

    use super::clipboard::{ClipboardResult, ClipboardWriter, PersistentClipboard};

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    );
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    state.push_diagnostic(
        DiagnosticEntry {
            id: 42,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "broomie_tui::test".to_string(),
            message: "Something broke for /Users/alice".to_string(),
            detail: Some("Authorization: Bearer supersecret".to_string()),
            origin: DiagnosticOrigin::Live,
        },
        false,
    );

    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_writer = captured.clone();
    let ok_writer: Arc<dyn ClipboardWriter> = Arc::new(move |text: &str| {
        captured_writer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(text.to_string());
        Ok(())
    });
    let (res_tx, mut res_rx) = mpsc::channel::<ClipboardResult>(4);
    let worker = match PersistentClipboard::spawn_with_writer(res_tx, ok_writer) {
        Ok(w) => w,
        Err(err) => panic!("spawn_with_writer ok: {err}"),
    };

    let effects = state.apply_action(Action::CopyBugReport);
    let Some(TuiEffect::CopyClipboard(payload)) = effects.into_iter().next() else {
        panic!("expected CopyClipboard effect");
    };
    worker.copy_async(payload);
    let Some(clip_res) = res_rx.recv().await else {
        panic!("expected ClipboardResult");
    };
    assert!(clip_res.result.is_ok());
    state.apply_clipboard_result(&clip_res.cmd, clip_res.result);

    {
        let stored = captured.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(stored.len(), 1);
        assert!(stored[0].contains("## Broomie Diagnostic Report"));
        assert!(!stored[0].contains("alice"));
        assert!(!stored[0].contains("supersecret"));
    }
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].level, StatusLevel::Success);
    assert_eq!(state.toasts[0].repeat_count, 1);

    drop(worker);

    // Failing clipboard replaces optimistic success toast with an informative error toast.
    state.dismiss_toasts();
    let fail_writer: Arc<dyn ClipboardWriter> =
        Arc::new(|_: &str| Err(TuiError::Clipboard("no X11/Wayland display".into())));
    let (fail_tx, mut fail_rx) = mpsc::channel::<ClipboardResult>(4);
    let fail_worker = match PersistentClipboard::spawn_with_writer(fail_tx, fail_writer) {
        Ok(w) => w,
        Err(err) => panic!("spawn_with_writer fail: {err}"),
    };
    let effects_all = state.apply_action(Action::CopyAllBugReports);
    let Some(TuiEffect::CopyClipboard(all_payload)) = effects_all.into_iter().next() else {
        panic!("expected CopyClipboard effect for CopyAllBugReports");
    };
    fail_worker.copy_async(all_payload);
    let Some(fail_res) = fail_rx.recv().await else {
        panic!("expected failing ClipboardResult");
    };
    state.apply_clipboard_result(&fail_res.cmd, fail_res.result);

    assert!(!state.toasts.iter().any(|t| t.level == StatusLevel::Success));
    assert!(state.toasts.iter().any(|t| {
        t.level == StatusLevel::Error && t.message.contains("no X11/Wayland display")
    }));
    let Some(banner) = state.status_banner.as_ref() else {
        panic!("expected error banner");
    };
    assert_eq!(banner.level, StatusLevel::Error);
    assert!(banner.message.contains("no X11/Wayland display"));
    drop(fail_worker);
}

#[cfg(unix)]
#[test]
fn clipboard_large_stdin_write_to_wedged_tool_times_out_and_reaps_child() {
    use std::process::{Command, Stdio};
    use std::time::Instant;

    use super::clipboard::run_command_with_stdin_timeout;

    // Payload far larger than Linux/macOS default pipe buffer (64 KiB) so synchronous
    // `stdin.write_all` before timeout would hang indefinitely against `sleep`.
    let huge_payload = "x".repeat(1024 * 1024);

    let mut wedged = Command::new("sleep");
    wedged
        .arg("30")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let started = Instant::now();
    let err = run_command_with_stdin_timeout(
        wedged,
        "sleep-clipboard",
        &huge_payload,
        Duration::from_millis(150),
    )
    .expect_err("wedged clipboard tool must time out even on >1MiB stdin");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timeout took too long: {:?}",
        started.elapsed()
    );
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err}"
    );

    // A normal consumer drains the full >1MiB payload and succeeds.
    let mut consumer = Command::new("sh");
    consumer
        .args(["-c", "cat >/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    run_command_with_stdin_timeout(
        consumer,
        "cat-clipboard",
        &huge_payload,
        Duration::from_secs(2),
    )
    .expect("large payload copied cleanly when tool reads stdin");
}

#[tokio::test]
async fn daemon_busy_tagged_core_error_redirects_without_clobbering_banner_or_double_toast() {
    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::SystemSettings),
    );
    state.tools_subview = ToolsSubView::Update;
    let cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(cancel);
    let (tx, _rx) = mpsc::channel(8);
    tracker.spawn(
        Arc::new(MockCoreBackend::new()),
        CoreCommand::ApplyUpdate {
            repo: broomie_core::DEFAULT_UPDATE_REPO.to_string(),
            target_package: broomie_core::UpdatePackage::Cli,
            force: false,
        },
        tx,
    );

    let busy_err = BroomieError::DaemonBusy {
        active_jobs: 2,
        active_mutating_tasks: 1,
    }
    .to_string();
    let redrawn = apply_tagged_core_msg(
        super::runtime::TaggedCoreMsg::Event {
            kind: TaskKind::UpdateApply,
            generation: 1,
            event: Box::new(CoreEvent::Error(format!(
                "[update / ApplyUpdate] {busy_err}"
            ))),
        },
        &mut tracker,
        &mut state,
    );
    assert!(redrawn);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ForceApplyUpdate)
    ));
    let banner = state
        .status_banner
        .as_ref()
        .expect("warning banner must remain set");
    assert_eq!(banner.level, StatusLevel::Warning);
    assert_eq!(
        banner.message,
        crate::i18n::tr(state.language, "update.daemon_busy_redirect")
    );
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].level, StatusLevel::Warning);
    assert_eq!(state.toasts[0].message, banner.message);
    assert_eq!(state.unread_error_count, 0);
}

#[tokio::test]
async fn prepare_force_update_backend_stops_daemon_before_detaching_to_local() {
    use broomie_core::events::BackendMode;
    use broomie_core::storage::StorageDb;
    use broomie_core::{
        ClientKind, DaemonEndpoint, DaemonServer, DaemonServerConfig, RealCoreBackend,
        connect_existing,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let sock_dir = tmp.path().join("sock");
    broomie_core::ensure_secure_socket_dir(&sock_dir).expect("mkdir secure sock");
    #[cfg(unix)]
    let socket_path = sock_dir.join("daemon.sock");
    #[cfg(target_os = "windows")]
    let socket_path = {
        use std::sync::atomic::AtomicU64;
        static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(
            r"\\.\pipe\broomie-tui-test-{}-{seq}",
            std::process::id()
        ))
    };
    let ep = DaemonEndpoint {
        socket_path,
        lock_path: sock_dir.join("daemon.lock"),
    };

    let db = StorageDb::open_in_memory().expect("in-memory db");
    let srv_backend = Arc::new(
        RealCoreBackend::with_context(
            PlatformProfile::detect(),
            paths.clone(),
            BroomieConfig::default(),
            Some(db),
        )
        .expect("srv backend"),
    );
    let srv = DaemonServer::bind_with_options(
        DaemonServerConfig {
            endpoint: ep.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
        },
        srv_backend,
        None,
        CancellationToken::new(),
    )
    .await
    .expect("bind daemon");
    let srv_handle = tokio::spawn(async move { srv.serve().await });

    let client = connect_existing(&ep, ClientKind::Tui)
        .await
        .expect("connect")
        .expect("daemon running");
    let mut backend: Arc<dyn CoreBackend> = Arc::new(client);
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::SystemSettings),
    )
    .with_runtime_info(backend.runtime_info());
    state.tools_subview = ToolsSubView::Update;
    assert!(matches!(
        state.runtime_info.mode,
        BackendMode::Daemon { .. }
    ));

    prepare_force_update_backend(&mut backend, &mut state).await;

    assert!(backend.daemon_control().is_none());
    assert_eq!(state.runtime_info.mode, BackendMode::Standalone);
    assert!(state.daemon_status_info.is_none());
    assert!(state.daemon_background_jobs.is_empty());
    assert!(
        connect_existing(&ep, ClientKind::Tui)
            .await
            .expect("probe endpoint")
            .is_none(),
        "daemon endpoint must refuse connections after shutdown"
    );
    #[cfg(unix)]
    assert!(
        !ep.socket_path.exists(),
        "daemon socket must be closed before local ApplyUpdate starts"
    );
    srv_handle
        .await
        .expect("daemon join")
        .expect("daemon clean exit");
}

#[test]
fn cleanup_sort_tie_breakers_cloud_provider_and_empty_browser_domains() {
    use broomie_core::analyzer::{OrphanedAppEntry, RemnantConfidence, RemnantKind};
    use broomie_core::cleaners::{
        CleanItem, CleanMethod, CleanerCategory, DomainStorageEntry, RiskLevel,
    };

    let item =
        |id: &str, label: &str, path: &str, size: u64, cat: CleanerCategory, risk: RiskLevel| {
            CleanItem {
                id: id.to_string(),
                cleaner_id: "test".to_string(),
                label: label.to_string(),
                path: PathBuf::from(path),
                allowed_root: None,
                size_bytes: size,
                file_count: 1,
                category: cat,
                risk,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            }
        };

    // Equal size tie-breaks alphabetically by case-insensitive label
    let a = item(
        "1",
        "zebra",
        "/tmp/z",
        1024,
        CleanerCategory::System,
        RiskLevel::Safe,
    );
    let b = item(
        "2",
        "Alpha",
        "/tmp/a",
        1024,
        CleanerCategory::App,
        RiskLevel::Caution,
    );
    let mut refs = vec![&a, &b];
    super::state::sort_clean_items_by_cleanup(&mut refs, CleanupSortBy::Size, true);
    assert_eq!(
        refs.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
        vec!["2", "1"]
    );

    // Cloud provider classification covers all providers
    assert_eq!(
        classify_cloud_provider(&item(
            "c1",
            "iCloud Drive local copy: doc.pdf",
            "/Users/u/Library/Mobile Documents/com~apple~CloudDocs/doc.pdf",
            10,
            CleanerCategory::System,
            RiskLevel::Moderate
        )),
        "iCloud Drive"
    );
    assert_eq!(
        classify_cloud_provider(&item(
            "c2",
            "Content cache",
            "/Users/u/Library/Application Support/Google/DriveFS/cache",
            10,
            CleanerCategory::System,
            RiskLevel::Safe
        )),
        "Google Drive"
    );

    // Domain browser sort keeps entries with no browsers after detected browsers when ascending
    let backend = MockCoreBackend::new();
    let mut state = AppState::new(backend.profile(), backend.config(), backend.paths(), None);
    state.browser_domains = vec![
        DomainStorageEntry {
            domain: "empty-browser.example".to_string(),
            browsers: Vec::new(),
            cookie_count: 1,
            history_count: 0,
            local_storage_bytes: 100,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 100,
            is_allowlisted: false,
            is_suggested_login: false,
        },
        DomainStorageEntry {
            domain: "brave.example".to_string(),
            browsers: vec!["Brave".to_string()],
            cookie_count: 1,
            history_count: 0,
            local_storage_bytes: 50,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 50,
            is_allowlisted: false,
            is_suggested_login: false,
        },
    ];
    state.domain_sort_by = DomainSortBy::Browser;
    state.domain_sort_desc = false;
    let sorted_doms = state.filtered_browser_domains();
    assert_eq!(sorted_doms[0].domain, "brave.example");
    assert_eq!(sorted_doms[1].domain, "empty-browser.example");

    // OrphanSortBy::Kind respects active localization
    state.orphaned_app_data = vec![
        OrphanedAppEntry {
            id: "o_prefs".to_string(),
            app_guess: "AppA".to_string(),
            path: PathBuf::from("/tmp/a"),
            size_bytes: 100,
            kind: RemnantKind::Config,
            confidence: RemnantConfidence::High,
            reason: String::new(),
            selected_by_default: true,
        },
        OrphanedAppEntry {
            id: "o_cache".to_string(),
            app_guess: "AppB".to_string(),
            path: PathBuf::from("/tmp/b"),
            size_bytes: 100,
            kind: RemnantKind::Cache,
            confidence: RemnantConfidence::High,
            reason: String::new(),
            selected_by_default: true,
        },
    ];
    state.orphan_sort_by = OrphanSortBy::Kind;
    state.orphan_sort_desc = false;
    state.language = Language::En;
    assert_eq!(state.filtered_orphaned_app_data()[0].id, "o_cache"); // "Cache" < "Config"
    state.language = Language::Vi;
    assert_eq!(state.filtered_orphaned_app_data()[0].id, "o_cache"); // "Bộ nhớ đệm" < "Cấu hình"
}

#[test]
fn dev_cache_sweep_profile_schedule_cadence_and_palette_actions() {
    let backend = MockCoreBackend::new();
    let mut state = AppState::new(backend.profile(), backend.config(), backend.paths(), None);
    // Even if loaded config pre-dates dev-cache-sweep, all 4 built-in profiles appear.
    state
        .config
        .hygiene_profiles
        .retain(|p| p.name != "dev-cache-sweep");
    let profiles = state.hygiene_profiles_list();
    assert_eq!(profiles.len(), 4);
    assert_eq!(profiles[3].name, "dev-cache-sweep");

    state.apply_action(Action::SelectTab(TabId::SystemSettings));
    state.tools_subview = ToolsSubView::Optimize;

    // Cycle to dev-cache-sweep (index 3)
    for _ in 0..3 {
        let eff = state.apply_action(Action::CycleHygieneProfile);
        assert!(eff.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::HygieneTimerStatus { .. })
        )));
    }
    assert_eq!(state.hygiene_profile_selected, 3);

    // Cycle cadence 72h -> 168h
    let cadence_eff = state.apply_action(Action::CycleHygieneCadence);
    assert!(cadence_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
            profile_name,
            interval_hours: 168,
            ..
        }) if profile_name == "dev-cache-sweep"
    )));

    // Palette command selects dev-cache-sweep and enables schedule
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    let toggle_eff = state.apply_action(Action::ToggleDevCacheSweepSchedule);
    assert_eq!(state.active_tab, TabId::SystemSettings);
    assert_eq!(state.tools_subview, ToolsSubView::Optimize);
    assert_eq!(state.hygiene_profile_selected, 3);
    assert!(toggle_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
            profile_name,
            enabled: true,
            ..
        }) if profile_name == "dev-cache-sweep"
    )));

    // Live RunDevCacheSweep opens permanent delete confirmation modal (EN + VI)
    state.language = Language::En;
    state.apply_action(Action::RunDevCacheSweep { dry_run: false });
    let modal_en = state.confirm_modal.as_ref().expect("confirm modal");
    assert!(modal_en.title.contains("Permanent Delete"));
    assert!(modal_en.message.contains("permanently deleted"));
    assert!(matches!(
        modal_en.action,
        ConfirmAction::RunHygieneProfile {
            ref profile_name,
            dry_run: false,
        } if profile_name == "dev-cache-sweep"
    ));

    state.confirm_modal = None;
    state.language = Language::Vi;
    state.apply_action(Action::RunDevCacheSweep { dry_run: false });
    let modal_vi = state.confirm_modal.as_ref().expect("confirm modal VI");
    assert!(modal_vi.title.contains("Xóa vĩnh viễn"));
    assert!(modal_vi.message.contains("xóa vĩnh viễn"));
}

#[test]
fn clipboard_wl_copy_uses_plain_text_mime_and_probed_wayland_socket() {
    use super::clipboard::{ClipboardEnv, ClipboardTool, build_clipboard_tool_command};

    let env = ClipboardEnv {
        wayland_display: Some("wayland-1".to_string()),
        display: None,
        has_utf8_locale: true,
    };
    let cmd = build_clipboard_tool_command(ClipboardTool::WlCopy, &env);
    assert_eq!(cmd.get_program(), "wl-copy");
    let args: Vec<&str> = cmd
        .get_args()
        .map(|a| a.to_str().unwrap_or_default())
        .collect();
    assert_eq!(args, vec!["--type", "text/plain;charset=utf-8"]);
    let envs: Vec<(&str, Option<&str>)> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_str().unwrap_or_default(), v.and_then(|s| s.to_str())))
        .collect();
    assert!(envs.contains(&("WAYLAND_DISPLAY", Some("wayland-1"))));

    #[cfg(unix)]
    {
        use std::os::unix::net::UnixListener;

        use super::clipboard::probe_wayland_socket_in_dir;

        let tmp = tempfile::tempdir().expect("tempdir");
        assert_eq!(probe_wayland_socket_in_dir(tmp.path()), None);

        // Stale non-socket `.lock` file must be ignored.
        std::fs::write(tmp.path().join("wayland-1.lock"), b"").expect("write lock");
        assert_eq!(probe_wayland_socket_in_dir(tmp.path()), None);

        // Single live socket resolves cleanly.
        let sock1 = tmp.path().join("wayland-1");
        let _listener1 = UnixListener::bind(&sock1).expect("bind wayland-1");
        assert_eq!(
            probe_wayland_socket_in_dir(tmp.path()),
            Some("wayland-1".to_string())
        );

        // Ambiguous >1 live sockets must not guess.
        let sock2 = tmp.path().join("wayland-2");
        let _listener2 = UnixListener::bind(&sock2).expect("bind wayland-2");
        assert_eq!(probe_wayland_socket_in_dir(tmp.path()), None);
    }
}

#[test]
fn clipboard_osc52_sequence_and_fallback_chain() {
    use std::cell::RefCell;

    use super::clipboard::{
        ClipboardEnv, ClipboardPlatform, ClipboardTool, copy_with_runners_and_osc52,
        format_osc52_sequence,
    };

    let seq = format_osc52_sequence("hello\n").expect("valid osc52");
    assert_eq!(seq, "\x1b]52;c;aGVsbG8K\x07");

    let oversized = "a".repeat(80_000);
    assert!(format_osc52_sequence(&oversized).is_err());

    // Headless Linux (no display) falls back safely to OSC 52.
    let headless = ClipboardEnv::default();
    let osc_seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let headless_ok = copy_with_runners_and_osc52(
        ClipboardPlatform::Linux,
        &headless,
        "error log text",
        |_, _| panic!("native tool must not run without display"),
        |_| panic!("arboard must not run without display"),
        |payload| {
            osc_seen.borrow_mut().push(payload.to_string());
            Ok(())
        },
    );
    assert!(headless_ok.is_ok());
    assert_eq!(*osc_seen.borrow(), vec!["error log text".to_string()]);

    // When Wayland/X11 tools and arboard all fail, OSC 52 is attempted last.
    let wayland_env = ClipboardEnv {
        wayland_display: Some("wayland-0".to_string()),
        display: None,
        has_utf8_locale: true,
    };
    let trace: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let fallback_ok = copy_with_runners_and_osc52(
        ClipboardPlatform::Linux,
        &wayland_env,
        "report",
        |tool, _| {
            assert_eq!(tool, ClipboardTool::WlCopy);
            trace.borrow_mut().push("wl-copy");
            Err(TuiError::Clipboard("wl-copy failed".into()))
        },
        |_| {
            trace.borrow_mut().push("arboard");
            Err(TuiError::Clipboard("arboard failed".into()))
        },
        |_| {
            trace.borrow_mut().push("osc52");
            Ok(())
        },
    );
    assert!(fallback_ok.is_ok());
    assert_eq!(*trace.borrow(), vec!["wl-copy", "arboard", "osc52"]);
}

#[test]
fn diagnostic_report_saves_under_log_dir_prunes_to_30_and_falls_back_on_clipboard_failure() {
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};
    use chrono::TimeZone as _;

    use super::clipboard::ClipboardWriter;
    use super::diagnostics_report::{
        MAX_SAVED_DIAGNOSTIC_REPORTS, diagnostic_reports_dir, save_diagnostic_report_to_dir,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let reports_dir = diagnostic_reports_dir(&paths);
    assert_eq!(reports_dir, paths.state_dir.join("reports"));

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        paths.clone(),
        Some(TabId::Dashboard),
    );
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    state.push_diagnostic(
        DiagnosticEntry {
            id: 1,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "broomie_tui::test".to_string(),
            message: "Failure under /Users/alice/app".to_string(),
            detail: Some("token=secret_value_123".to_string()),
            origin: DiagnosticOrigin::Live,
        },
        false,
    );

    // 1. Dedicated `[e]` SaveDiagnosticReport saves redacted report and stores path.
    let save_eff = state.apply_action(Action::SaveDiagnosticReport);
    assert!(save_eff.is_empty());
    let saved_path = state
        .last_saved_diagnostic_report_path
        .clone()
        .expect("saved report path recorded");
    assert!(saved_path.starts_with(&reports_dir));
    assert!(saved_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&saved_path)
            .expect("saved report metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "diagnostic report must be created 0o600");
    }
    let saved_body = std::fs::read_to_string(&saved_path).expect("read saved report");
    assert!(saved_body.contains("## Broomie Diagnostic Report"));
    assert!(!saved_body.contains("alice"));
    assert!(!saved_body.contains("secret_value_123"));
    assert_eq!(state.toasts[0].level, StatusLevel::Success);
    assert!(
        state.toasts[0]
            .message
            .contains(&saved_path.display().to_string())
    );

    // 2. Failing clipboard on copy falls back cleanly with the saved report path in EN & VI.
    struct FailingClipboard;
    impl ClipboardWriter for FailingClipboard {
        fn write_text(&self, _text: &str) -> Result<(), TuiError> {
            Err(TuiError::Clipboard("no compositor socket".to_string()))
        }
    }

    state.language = Language::En;
    state.dismiss_toasts();
    assert!(
        state
            .copy_selected_diagnostic_report_with(&FailingClipboard)
            .is_err()
    );
    let en_fallback_path = state
        .last_saved_diagnostic_report_path
        .clone()
        .expect("fallback saved path EN");
    assert!(en_fallback_path.exists());
    assert!(state.toasts[0].message.contains("Clipboard unavailable"));
    assert!(
        state.toasts[0]
            .message
            .contains(&en_fallback_path.display().to_string())
    );

    state.language = Language::Vi;
    state.dismiss_toasts();
    assert!(
        state
            .copy_all_diagnostic_reports_with(&FailingClipboard)
            .is_err()
    );
    let vi_fallback_path = state
        .last_saved_diagnostic_report_path
        .clone()
        .expect("fallback saved path VI");
    assert!(vi_fallback_path.exists());
    assert!(
        state.toasts[0]
            .message
            .contains(&vi_fallback_path.display().to_string())
    );

    // 3. Pruning keeps at most 30 recent diagnostic-report-*.md files.
    let prune_dir = tmp.path().join("prune-reports");
    let base_ts = Utc.with_ymd_and_hms(2026, 12, 6, 1, 0, 0).unwrap();
    for i in 0..35 {
        let ts = base_ts + chrono::Duration::seconds(i);
        save_diagnostic_report_to_dir(&prune_dir, &format!("report #{i}"), ts)
            .expect("save report");
    }
    let remaining: Vec<_> = std::fs::read_dir(&prune_dir)
        .expect("read prune dir")
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("diagnostic-report-") && n.ends_with(".md"))
        })
        .collect();
    assert_eq!(remaining.len(), MAX_SAVED_DIAGNOSTIC_REPORTS);
}

#[test]
fn clean_completed_trash_mode_does_not_promote_pending_elevation_password() {
    use broomie_core::platform::ElevationPassword;
    use broomie_core::{CleanSummary, CoreEvent, DeletionMode};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Dashboard),
    );

    state.pending_elevation_password = Some(ElevationPassword::new("unverified".to_string()));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "trash-only".to_string(),
        mode: DeletionMode::Trash,
        outcomes: Vec::new(),
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        freed_bytes: 128,
    }));
    assert!(!state.has_cached_session_elevation_password());
    assert!(state.pending_elevation_password.is_none());

    state.pending_elevation_password = Some(ElevationPassword::new("verified".to_string()));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "perm-ok".to_string(),
        mode: DeletionMode::Permanent,
        outcomes: Vec::new(),
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        freed_bytes: 256,
    }));
    assert!(state.has_cached_session_elevation_password());
    assert!(state.pending_elevation_password.is_none());
}

#[test]
fn disk_tab_emits_depth_3_and_enter_item_lazily_scans_pruned_dirs() {
    use broomie_core::analyzer::DiskTreeNode;

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Dashboard),
    );
    let home = state.paths.home.clone();

    // 1. Entering Disk tab emits ScanDisk with max_depth: Some(3).
    let enter_eff = state.apply_action(Action::SelectTab(TabId::Disk));
    assert!(enter_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanDisk {
            root,
            max_depth: Some(3),
        }) if *root == home
    )));

    // 2. Populate DiskTree with a pruned child (`children` empty, `file_count > 0 || dir_count > 0`)
    //    and an empty directory (`file_count == 0 && dir_count == 0`).
    let deep_dir = home.join("deep_pruned");
    let empty_dir = home.join("empty_dir");
    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "home".to_string(),
        path: home.clone(),
        size_bytes: 8_192,
        apparent_bytes: 8_192,
        file_count: 5,
        dir_count: 3,
        is_dir: true,
        modified_at: None,
        children: vec![
            DiskTreeNode {
                name: "deep_pruned".to_string(),
                path: deep_dir.clone(),
                size_bytes: 8_192,
                apparent_bytes: 8_192,
                file_count: 5,
                dir_count: 1,
                is_dir: true,
                modified_at: None,
                children: Vec::new(),
            },
            DiskTreeNode {
                name: "empty_dir".to_string(),
                path: empty_dir,
                size_bytes: 0,
                apparent_bytes: 0,
                file_count: 0,
                dir_count: 0,
                is_dir: true,
                modified_at: None,
                children: Vec::new(),
            },
        ],
    }));

    // 3. Pressing Enter on `deep_pruned` pushes breadcrumb and triggers lazy `ScanDisk` (max_depth: 3).
    state.disk_subview = DiskSubView::Tree;
    state.disk_selected = 0;
    let drill_eff = state.apply_action(Action::EnterItem);
    assert_eq!(state.disk_breadcrumb, vec!["deep_pruned".to_string()]);
    assert!(drill_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanDisk {
            root,
            max_depth: Some(3),
        }) if *root == deep_dir
    )));

    // 4. Delivering `DiskTreeReady` for `deep_dir` splices children in-place while preserving breadcrumb.
    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "deep_pruned".to_string(),
        path: deep_dir.clone(),
        size_bytes: 8_192,
        apparent_bytes: 8_192,
        file_count: 5,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "grandchild".to_string(),
            path: deep_dir.join("grandchild"),
            size_bytes: 8_192,
            apparent_bytes: 8_192,
            file_count: 5,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        }],
    }));
    assert_eq!(state.disk_breadcrumb, vec!["deep_pruned".to_string()]);
    let cur = state.current_disk_node().expect("current drilled node");
    assert_eq!(cur.children.len(), 1);
    assert_eq!(cur.children[0].name, "grandchild");

    // 5. Going back and entering `empty_dir` must NOT trigger lazy ScanDisk.
    state.apply_action(Action::GoBack);
    assert!(state.disk_breadcrumb.is_empty());
    state.disk_selected = 1; // empty_dir (smaller than deep_pruned)
    let empty_eff = state.apply_action(Action::EnterItem);
    assert_eq!(state.disk_breadcrumb, vec!["empty_dir".to_string()]);
    assert!(empty_eff.is_empty());
}

#[tokio::test]
async fn shutdown_daemon_effect_updates_runtime_info_to_standalone_cleanly() {
    use std::sync::atomic::AtomicBool;

    use broomie_core::daemon::{DaemonEndpoint, DaemonStatusInfo};
    use broomie_core::events::{BackendMode, BackendRuntimeInfo, DaemonControl};

    struct ToggleShutdownControl(Arc<AtomicBool>);

    impl DaemonControl for ToggleShutdownControl {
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
            Box::pin(async move { Err(BroomieError::Other("stopped".to_string())) })
        }
        fn list_background_jobs<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Vec<broomie_core::daemon::BackgroundJobInfo>, BroomieError>,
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
                dyn std::future::Future<
                        Output = Result<broomie_core::daemon::BackgroundJobInfo, BroomieError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("unsupported".to_string())) })
        }
        fn attach_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
            _events: mpsc::Sender<CoreEvent>,
            _cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<broomie_core::daemon::BackgroundJobInfo, BroomieError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("unsupported".to_string())) })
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
            Box::pin(async move {
                self.0.store(true, Ordering::SeqCst);
                Ok((true, "daemon shutting down".to_string()))
            })
        }
        fn daemon_endpoint(&self) -> Option<DaemonEndpoint> {
            None
        }
        fn daemon_pid(&self) -> Option<u32> {
            (!self.0.load(Ordering::SeqCst)).then_some(4242)
        }
    }

    struct ToggleDaemonBackend {
        inner: MockCoreBackend,
        stopped: Arc<AtomicBool>,
    }

    impl CoreBackend for ToggleDaemonBackend {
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
            if self.stopped.load(Ordering::SeqCst) {
                BackendRuntimeInfo {
                    mode: BackendMode::Standalone,
                    build_id: "test-build".to_string(),
                }
            } else {
                BackendRuntimeInfo {
                    mode: BackendMode::Daemon {
                        pid: 4242,
                        uptime_secs: 5,
                        active_jobs: 1,
                        persistent: false,
                        socket_path: "/tmp/test.sock".to_string(),
                    },
                    build_id: "test-build".to_string(),
                }
            }
        }
        fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
            Some(Arc::new(ToggleShutdownControl(Arc::clone(&self.stopped))))
        }
    }

    let backend = ToggleDaemonBackend {
        inner: MockCoreBackend::new(),
        stopped: Arc::new(AtomicBool::new(false)),
    };
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    );
    state.runtime_info = backend.runtime_info();
    assert!(matches!(
        state.runtime_info.mode,
        BackendMode::Daemon { .. }
    ));

    let redraw = handle_shutdown_daemon_effect(&mut state, &backend, true).await;
    assert!(redraw);
    assert_eq!(state.runtime_info.mode, BackendMode::Standalone);
    assert!(state.daemon_status_info.is_none());
    assert!(state.daemon_background_jobs.is_empty());

    // Subsequent commands still succeed cleanly without poisoning.
    let (tx, mut rx) = mpsc::channel(4);
    backend
        .execute(CoreCommand::DetectPlatform, tx, CancellationToken::new())
        .await
        .expect("subsequent command after shutdown must succeed");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));
}

#[tokio::test]
async fn tui_settings_auto_check_updates_and_skipped_version_controls() {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::SystemSettings),
    );
    state.tools_subview = ToolsSubView::Settings;
    assert_eq!(SETTINGS_COUNT, 38);
    assert!(state.config.auto_check_updates);
    assert_eq!(state.config.skipped_update_version, None);

    // Setting 35 toggles auto_check_updates and marks config_dirty.
    state.expand_and_select_setting(35);
    let eff = state.apply_action(Action::EnterItem);
    assert!(eff.is_empty());
    assert!(!state.config.auto_check_updates);
    assert!(state.config_dirty);

    // Setting 36 clears skipped_update_version when set.
    state.config_dirty = false;
    state.config.skipped_update_version = Some("0.9.5".to_string());
    state.expand_and_select_setting(36);
    let eff_clear = state.apply_action(Action::EnterItem);
    assert!(eff_clear.is_empty());
    assert_eq!(state.config.skipped_update_version, None);
    assert!(state.config_dirty);

    // Re-running clear when None leaves config_dirty untouched.
    state.config_dirty = false;
    let _ = state.apply_action(Action::EnterItem);
    assert!(!state.config_dirty);

    // Verify 4 collapsible groups partition all 38 setting IDs and toggle cleanly.
    let mut all_ids: Vec<usize> = SettingsGroup::ALL
        .iter()
        .flat_map(|g| g.setting_ids().iter().copied())
        .collect();
    all_ids.sort_unstable();
    all_ids.dedup();
    assert_eq!(all_ids, (0..SETTINGS_COUNT).collect::<Vec<_>>());
    state.settings_expanded_groups = [true, false, false, false];
    assert_eq!(
        state.visible_settings_rows().len(),
        4 + SettingsGroup::GeneralAppearance.setting_ids().len()
    );
    state.settings_selected = 0; // GroupHeader(GeneralAppearance)
    let _ = state.apply_action(Action::EnterItem);
    assert!(!state.settings_expanded_groups[0]);
    assert_eq!(state.visible_settings_rows().len(), 4);

    // Render Settings view across TestBackend to confirm both rows display cleanly.
    state.expand_and_select_setting(35);
    let mut terminal = Terminal::new(TestBackend::new(110, 48)).expect("test terminal");
    terminal
        .draw(|frame| crate::render_app(frame, &mut state))
        .expect("render settings with Wave 5 rows");
}

#[test]
fn v14_task_kind_covers_all_v14_commands_distinctly() {
    use broomie_core::monitor::EcmpProbeConfig;
    use broomie_core::recovery::{
        AcrStitchOptions, EmergencyEvacuationPlan, KeywordSearchRequest, MdatStrategy, ScanMode,
        SecretRecoveryKey, UnlockCredential, VirtualRaidConfig, VirtualRaidLayout,
        VirtualRaidLevel, VirtualRaidMemberSpec,
    };
    use std::collections::HashSet;

    let dummy_plan = EmergencyEvacuationPlan {
        device_id: "/dev/sda".to_string(),
        source_mount: PathBuf::from("/mnt/failing"),
        dest_dir: Some(PathBuf::from("/tmp/evac")),
        destination_check: None,
        items: Vec::new(),
        total_bytes: 0,
        critical_count: 0,
        documents_count: 0,
        warnings: Vec::new(),
    };
    let dummy_raid = VirtualRaidConfig {
        level: VirtualRaidLevel::Raid5,
        layout: VirtualRaidLayout::LeftSymmetric,
        chunk_size_bytes: 65536,
        sector_size: 512,
        members: vec![VirtualRaidMemberSpec {
            slot_index: 0,
            path: Some(PathBuf::from("/tmp/d0.img")),
            data_offset_bytes: 0,
            member_size_bytes: None,
        }],
        raid10_copies: 2,
        array_size_bytes: None,
    };

    let v14_cmds = [
        CoreCommand::UnlockEncryptedVolume {
            source_path: PathBuf::from("/tmp/luks.img"),
            partition_offset: Some(0),
            partition_length: None,
            credential: UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".to_string())),
        },
        CoreCommand::CloseUnlockedVolume {
            session_id: "unlock-1".to_string(),
        },
        CoreCommand::GenerateDdrescueDomainMapfile {
            source_path: PathBuf::from("/tmp/fs.img"),
            output_mapfile_path: PathBuf::from("/tmp/dom.map"),
            rescue_allocated_only: true,
            unlocked_session_id: None,
        },
        CoreCommand::ApplyDdrescueFillMode {
            image_path: PathBuf::from("/tmp/out.img"),
            mapfile_path: PathBuf::from("/tmp/out.map"),
            marker: "BAD".to_string(),
            dry_run: true,
        },
        CoreCommand::AnalyzeDdrescueBadSectorImpact {
            mapfile_path: PathBuf::from("/tmp/out.map"),
            session_id: "sess-1".to_string(),
        },
        CoreCommand::RepairMp4Streaming {
            broken_path: PathBuf::from("/tmp/broken.mp4"),
            reference_path: PathBuf::from("/tmp/ref.mp4"),
            output_path: PathBuf::from("/tmp/repaired.mp4"),
            strategy: MdatStrategy::InterleavedAvScan,
            dry_run: true,
        },
        CoreCommand::BuildRecoveryMacbTimeline {
            session_id: "sess-1".to_string(),
            cluster_window_secs: 60,
        },
        CoreCommand::SearchUnallocatedKeywords {
            source_path: PathBuf::from("/tmp/fs.img"),
            request: KeywordSearchRequest {
                patterns: vec!["needle".to_string()],
                is_regex: false,
                case_insensitive: true,
                context_bytes: 16,
                max_hits: 10,
            },
            use_free_map: true,
            unlocked_session_id: None,
        },
        CoreCommand::DiffSnapperSnapshots {
            config_name: "root".to_string(),
            pre_id: 1,
            post_id: 2,
        },
        CoreCommand::RollbackSnapperSnapshot {
            config_name: "root".to_string(),
            snapshot_id: 1,
            dry_run: true,
        },
        CoreCommand::ReloadExternalCarvingRules { user_path: None },
        CoreCommand::ProbeSmartStoryAndBenchmark {
            device_id: None,
            run_benchmark: false,
            benchmark_dir: None,
        },
        CoreCommand::ExportRmaDiagnosticBundle {
            out_path: PathBuf::from("/tmp/rma.zip"),
            device_id: None,
        },
        CoreCommand::PlanEmergencyEvacuation {
            device_id: "/dev/sda".to_string(),
            source_mount: PathBuf::from("/mnt/failing"),
            dest_dir: Some(PathBuf::from("/tmp/evac")),
        },
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: Box::new(dummy_plan),
            dest_dir: PathBuf::from("/tmp/evac"),
            allow_unknown_destination: false,
            include_disk_image_fallback: false,
            dry_run: true,
        },
        CoreCommand::StitchCameraVideoAcr {
            source_path: PathBuf::from("/tmp/card.img"),
            output_dir: PathBuf::from("/tmp/acr"),
            options: AcrStitchOptions::default(),
            unlocked_session_id: None,
        },
        CoreCommand::ScanVirtualRaid {
            config: dummy_raid,
            mode: Some(ScanMode::UnusedOnly),
            categories: Vec::new(),
            unlocked_session_id: None,
            run_scan: true,
        },
        CoreCommand::ScanRemoteDiskSsh {
            target_uri: "ssh://admin@nas:/srv".to_string(),
        },
        CoreCommand::PlanRemoteUpgrade {
            hosts: vec!["admin@nas".to_string()],
            pre_hook: None,
            post_hook: None,
        },
        CoreCommand::ApplyRemoteUpgrade {
            hosts: vec!["admin@nas".to_string()],
            pre_hook: None,
            post_hook: None,
            confirmed: true,
            dry_run: true,
        },
        CoreCommand::RunEcmpTraceroute {
            config: EcmpProbeConfig {
                target: "1.1.1.1".to_string(),
                ..EcmpProbeConfig::default()
            },
        },
        CoreCommand::RenderPrometheusMetrics,
    ];

    let mut seen = HashSet::new();
    for cmd in &v14_cmds {
        let kind = super::runtime::TaskKind::from_command(cmd);
        assert!(
            seen.insert(kind),
            "duplicate TaskKind {kind:?} for v0.14.0 command"
        );
    }
    assert_eq!(seen.len(), 22);
}

#[test]
fn tui03_tui04_keybindings_and_footer_hints_match_actions() {
    use crate::action::map_key_event;
    use crate::components::mini_hud::footer_hints_for_state;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);

    // Monitor -> NetworkIntel advertised hints map to real actions
    state.active_tab = TabId::Monitor;
    state.monitor_subview = MonitorSubView::NetworkIntel;
    let net_hints = footer_hints_for_state(&state);
    assert!(net_hints.iter().any(|(k, _)| *k == "W"));
    assert!(net_hints.iter().any(|(k, _)| *k == "B"));
    assert!(net_hints.iter().any(|(k, _)| *k == "v"));
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('W'), KeyModifiers::SHIFT),
            &state
        ),
        Action::CycleNetworkTimelineWindow
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('B'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ToggleNetworkSilentMode
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
            &state
        ),
        Action::PromptExportNetworkPcap
    );

    // Monitor -> TriggersLocks advertised hints + ProBalance/Lock bindings
    state.monitor_subview = MonitorSubView::TriggersLocks;
    let trig_hints = footer_hints_for_state(&state);
    assert!(trig_hints.iter().any(|(k, _)| *k == "F"));
    assert!(trig_hints.iter().any(|(k, _)| *k == "u"));
    assert!(trig_hints.iter().any(|(k, _)| *k == "P"));
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT),
            &state
        ),
        Action::PromptInspectFileLocks
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('B'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ToggleProBalance
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE),
            &state
        ),
        Action::WakeSelectedApp
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('P'), KeyModifiers::SHIFT),
            &state
        ),
        Action::RunProBalancePass { dry_run: false }
    );

    // Apps -> Q/C/z/Z & ClearBatchUninstallQueue
    state.active_tab = TabId::AppsUpgrades;
    state.tools_subview = ToolsSubView::Apps;
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('Q'), KeyModifiers::SHIFT),
            &state
        ),
        Action::RunBatchUninstallQueue { dry_run: false }
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('C'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ClearBatchUninstallQueue
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('z'), KeyModifiers::NONE),
            &state
        ),
        Action::SleepSelectedApp
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('Z'), KeyModifiers::SHIFT),
            &state
        ),
        Action::WakeSelectedApp
    );

    // Orphans -> 'c' hint
    state.tools_subview = ToolsSubView::Orphans;
    let orph_hints = footer_hints_for_state(&state);
    assert!(orph_hints.iter().any(|(k, _)| *k == "c"));
}

#[test]
fn tui09_emit_cleanup_script_warns_empty_and_filters_unsafe_items() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    std::fs::create_dir_all(paths.home.join(".cache/tui09")).expect("mkdir cache");
    let safe_file = paths.home.join(".cache/tui09/ok.tmp");
    let active_file = paths.home.join(".cache/tui09/active.tmp");
    std::fs::write(&safe_file, b"ok").expect("write ok");
    std::fs::write(&active_file, b"active").expect("write active");

    let mut state = AppState::new(
        PlatformProfile::detect(),
        BroomieConfig::default(),
        paths,
        None,
    );
    state.active_tab = TabId::Cleaner;
    state.prompt_modal = Some(PromptModal::new(
        "Emit",
        "Path",
        tmp.path().join("out.sh").display().to_string(),
        false,
        PromptAction::EmitCleanupScriptPath,
    ));
    let eff = state.apply_action(Action::Confirm);
    assert!(
        !eff.iter()
            .any(|e| matches!(e, TuiEffect::EmitCleanupScript { .. })),
        "empty selection must warn instead of emitting all cleaner items"
    );

    let make_item =
        |id: &str, path: PathBuf, active_pids: Vec<u32>| broomie_core::cleaners::CleanItem {
            id: id.to_string(),
            cleaner_id: "test.tui09".to_string(),
            label: id.to_string(),
            path,
            allowed_root: None,
            size_bytes: 2,
            file_count: 1,
            category: broomie_core::cleaners::CleanerCategory::System,
            risk: broomie_core::cleaners::RiskLevel::Safe,
            method: broomie_core::cleaners::CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids,
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

    let prot = super::runtime::filter_cleanup_script_items(
        &state,
        vec![make_item("bad", PathBuf::from("/etc/passwd"), Vec::new())],
    );
    assert!(
        prot.is_err(),
        "ProtectedPath must be rejected by SafetyGuard"
    );

    let (kept, skipped) = super::runtime::filter_cleanup_script_items(
        &state,
        vec![
            make_item("active", active_file, vec![std::process::id()]),
            make_item("safe", safe_file, Vec::new()),
        ],
    )
    .expect("filter safe + active");
    assert_eq!(skipped, 1);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, "safe");
}

#[test]
fn wave4_tui10_tui11_localized_badges_dashboard_bytes_and_palette_actions() {
    use super::permissions::{PermissionId, SystemPermissionsSnapshot, grant_single_permission};
    use super::state::{AgentsSubView, CleanupSortBy, DomainSortBy, OrphanSortBy};
    use crate::components::mini_hud::{build_footer_right_span, footer_hints_for_state};
    use crate::components::widgets::{activity_badge, agent_state_badge, risk_badge};
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::monitor::AgentState;
    use broomie_core::{Language, ScanProfile, ScanSummary};

    // TUI-10: localized badges & permissions
    let palette = crate::theme::ThemePalette::from_kind(broomie_core::ThemeKind::TokyoNight);
    assert_eq!(
        risk_badge(RiskLevel::Safe, Language::Vi, &palette).content,
        "[An toàn]"
    );
    assert_eq!(
        agent_state_badge(AgentState::Runaway, Language::Vi, &palette).content,
        "[Vượt kiểm soát]"
    );
    assert_eq!(
        activity_badge(None, Language::Vi, &palette).content,
        "[Toàn cục]"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let mut state = AppState::new(
        PlatformProfile::detect(),
        BroomieConfig::default(),
        paths.clone(),
        None,
    );
    let snap_vi =
        SystemPermissionsSnapshot::baseline_for_profile(&state.profile, None, Language::Vi);
    assert!(!snap_vi.entries.is_empty());
    let mut mac_profile = state.profile.clone();
    mac_profile.os = broomie_core::platform::OsKind::MacOs {
        version: "15.0".to_string(),
    };
    let granted_snap = grant_single_permission(
        &mac_profile,
        &paths,
        false,
        PermissionId::TouchIdSudo,
        None,
        Language::En,
    );
    let guidance_en = granted_snap.last_action_note.as_deref().unwrap_or("");
    assert!(guidance_en.contains("System & Settings -> Optimize"));
    assert!(!guidance_en.contains("Tools -> Optimize"));

    state.active_tab = TabId::Recovery;
    state.recovery_subview = super::state::RecoverySubView::Vault;
    let vault_hints = footer_hints_for_state(&state);
    assert!(
        vault_hints.iter().any(|(k, _)| *k == "[ / ]"),
        "subview key hint should use '[ / ]'"
    );
    assert!(!vault_hints.iter().any(|(k, _)| *k == "[/]"));

    // TUI-11: Dashboard footer selected bytes dynamically sums selected_item_ids
    state.active_tab = TabId::Dashboard;
    state.status_banner = None;
    state.scan_summary = Some(ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![
            CleanItem {
                id: "item-1".to_string(),
                cleaner_id: "test.tui11".to_string(),
                label: "One".to_string(),
                category: CleanerCategory::System,
                path: PathBuf::from("/tmp/1"),
                allowed_root: None,
                size_bytes: 1024,
                file_count: 1,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
            CleanItem {
                id: "item-2".to_string(),
                cleaner_id: "test.tui11".to_string(),
                label: "Two".to_string(),
                category: CleanerCategory::System,
                path: PathBuf::from("/tmp/2"),
                allowed_root: None,
                size_bytes: 4096,
                file_count: 1,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
        ],
        total_bytes: 5120,
        selected_bytes: 1024, // intentionally stale
        duration_ms: 1,
    });
    state.selected_item_ids.clear();
    state.selected_item_ids.insert("item-2".to_string());
    let badge = build_footer_right_span(&state, &palette).expect("selected badge");
    let badge_text = badge.content.as_ref();
    assert!(
        badge_text.contains('1'),
        "expected count 1, got {badge_text}"
    );
    assert!(
        badge_text.contains("4K"),
        "expected dynamic 4K instead of stale 1K, got {badge_text}"
    );

    // TUI-11: All 5 palette actions are reachable
    let _ = state.apply_action(Action::OpenCommandPalette);
    let palette_cmds = state.filtered_palette_commands();
    for expected_act in [
        Action::SetCleanerItemsSort(CleanupSortBy::Size),
        Action::SetDomainSort(DomainSortBy::Size),
        Action::SetOrphanSort(OrphanSortBy::Size),
        Action::SelectAgentsSubView(AgentsSubView::UsageCost),
        Action::RecoveryVaultRestore,
    ] {
        assert!(
            palette_cmds.iter().any(|c| c.action == expected_act),
            "missing palette command for {expected_act:?}"
        );
    }
}
