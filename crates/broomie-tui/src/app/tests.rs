use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode, ScanProfile,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::action::Action;
use crate::error::TuiError;

use super::runtime::{
    GUARD_PANIC_ACTIVE, TaskKind, TaskTracker, apply_tagged_core_msg,
    claim_panic_restore_for_thread,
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
        Some(TabId::Tools),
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
    assert!(detail.contains("tab=Tools"));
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
