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
        Some(TabId::Tools),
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
        Some(TabId::Logs),
    );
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
        Some(TabId::Tools),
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
        TuiEffect::DispatchCore(CoreCommand::InstallHygieneTimer { .. })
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

    // Expanded Settings (33) + Permissions subview
    assert_eq!(SETTINGS_COUNT, 33);
    state.tools_subview = ToolsSubView::Settings;
    state.settings_selected = 32;
    let d_eff = state.apply_action(Action::EnterItem);
    assert!(
        d_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::RefreshDaemonJobs))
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
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
        },
    )));
    assert_eq!(state.net_tx_history.last().copied(), Some(6));

    state.radar_subview = RadarSubView::Audit;
    let radar_eff = state.apply_action(Action::SelectTab(TabId::JunkRadar));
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
    state.active_tab = TabId::Tools;
    state.tools_subview = ToolsSubView::Settings;
    state.settings_selected = 15;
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
