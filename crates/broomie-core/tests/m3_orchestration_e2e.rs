//! End-to-end orchestration tests for Milestone M3 (`broomie-core` Wave 3B):
//! 1. Unified `PreMutationGuard` across `CleanItems`, `DeduplicateGroupZeroLoss`,
//!    `ApplyOptimization`, SQLite `audit_logs.snapshot_ref` persistence, fail-closed abort,
//!    `NoSnapshot` override, and `CoreCommand::RollbackPreMutationSnapshot`.
//! 2. External BYOK LLM orchestration (`TestLlmProfile`, `ListLlmModels`, `ExplainEntity`
//!    `AccessClass` split, unconditional Rust `safe_to_disable_or_clean = false` clamp, legacy
//!    migration without plaintext key persistence, diagnostics secret redaction).
//! 3. Track A/B commands (`AuditBackups`, `BackupHealthReport` in `SystemHealthScore`,
//!    `AssessAiModelsVramFit` / Apple Silicon 85% unified memory ceiling, `DedupeAiModelWeights`,
//!    `VerifyAuditChain`, `EvaluateAgentQuotas`) & headless `run_m3_agent_quota_tick` Two-Tier
//!    Autonomous Model (signed proposal + alert, **0 bytes auto-deleted**).
//! 4. `MockCoreBackend` coverage for all 8 M3 `CoreCommand`s.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use broomie_core::analyzer::DedupeAction;
use broomie_core::cleaners::{
    AiModelDuplicateCluster, AiModelEntry, AiModelRuntime, CleanItem, CleanMethod, CleanerCategory,
    RiskLevel, VramFitStatus,
};
use broomie_core::config::{BroomieConfig, DeletionMode};
use broomie_core::diagnostics::redact_diagnostic_text;
use broomie_core::engine::RealCoreBackend;
use broomie_core::engine::m3::{
    assess_ai_models_vram_from_parts, list_llm_models_with, test_llm_profile_with,
};
use broomie_core::explainer::{ExplainerKind, explain_entity_with_client};
use broomie_core::llm::wire::WireHttpRequest;
use broomie_core::llm::{
    LlmAuthKind, LlmClient, LlmConfig, LlmError, LlmNetworkPolicy, LlmProfile, LlmProtocol,
    LlmStructuredMode, LlmTransportResponse, LlmWireTransport, migrate_legacy_explainer_to_llm,
    resolve_profile_api_key, store_profile_api_key,
};
use broomie_core::monitor::{
    AgentQuotaPolicy, BackupHealthReport, BackupProviderKind, BackupProviderStatus,
    DeepSensorsSnapshot, GpuDeviceTelemetry, HarnessQuotaRule, ResourceMonitor,
    compute_health_score_with_backups,
};
use broomie_core::optimizer::{
    OptimizationAction, OptimizationCategory, OptimizationRecommendation, OptimizationRisk,
    OptimizationSeverity, OptimizationSummary,
};
use broomie_core::platform::{
    ElevationCredential, MockKeychainBackend, PlatformProfile, StandardPaths,
};
use broomie_core::pre_mutation::{PreMutationMode, PreMutationSnapshotPolicy};
use broomie_core::recovery::{
    DetectedTargetFs, PreMutationCommandRunner, PreMutationSnapshotProvider, RecoveryError,
    SnapshotCommandOutput, SnapshotRef,
};
use broomie_core::storage::StorageDb;
use broomie_core::{
    AccessClass, BroomieError, CoreBackend, CoreCommand, CoreEvent, MockCoreBackend,
};
use chrono::Utc;
use tempfile::tempdir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn exec_all<B: CoreBackend>(
    backend: &B,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    res.map(|()| events)
}

fn make_clean_item(id: &str, path: PathBuf, size_bytes: u64, risk: RiskLevel) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: "test.m3.cleaner".to_string(),
        label: format!("Test item {id}"),
        path,
        allowed_root: None,
        size_bytes,
        file_count: 1,
        category: CleanerCategory::System,
        risk,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }
}

struct FailingBtrfsRunner;

impl PreMutationCommandRunner for FailingBtrfsRunner {
    fn detect_target_fs(&self, target_root: &Path) -> Result<DetectedTargetFs, RecoveryError> {
        Ok(DetectedTargetFs {
            fs_type: "btrfs".to_string(),
            mount_point: target_root.to_path_buf(),
            source: "/dev/loop99".to_string(),
        })
    }

    fn run_command(
        &self,
        _program: &str,
        _args: &[String],
    ) -> Result<SnapshotCommandOutput, RecoveryError> {
        Ok(SnapshotCommandOutput {
            status_code: Some(1),
            success: false,
            stdout: String::new(),
            stderr: "simulated btrfs subvolume snapshot failure".to_string(),
        })
    }

    fn create_windows_restore_point(&self, _description: &str) -> Result<i64, RecoveryError> {
        Err(RecoveryError::UnsupportedFilesystem("mock".to_string()))
    }
}

struct NoLiveOsSnapshotRunner;

impl PreMutationCommandRunner for NoLiveOsSnapshotRunner {
    fn detect_target_fs(&self, _target_root: &Path) -> Result<DetectedTargetFs, RecoveryError> {
        panic!("test must not probe live OS filesystems via SystemPreMutationRunner");
    }

    fn run_command(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<SnapshotCommandOutput, RecoveryError> {
        panic!("test must not execute live OS snapshot command: {program} {args:?}");
    }

    fn create_windows_restore_point(&self, description: &str) -> Result<i64, RecoveryError> {
        panic!("test must not create live Windows restore point: {description}");
    }
}

struct ScriptedTransport {
    requests: Mutex<Vec<WireHttpRequest>>,
    responses: Mutex<Vec<Result<LlmTransportResponse, LlmError>>>,
}

impl ScriptedTransport {
    fn new(mut responses: Vec<Result<LlmTransportResponse, LlmError>>) -> Self {
        responses.reverse();
        Self {
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(responses),
        }
    }
}

impl LlmWireTransport for ScriptedTransport {
    fn execute(
        &self,
        _profile: &LlmProfile,
        req: &WireHttpRequest,
        _cancel: &CancellationToken,
    ) -> Result<LlmTransportResponse, LlmError> {
        self.requests.lock().unwrap().push(req.clone());
        self.responses
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Err(LlmError::Network("no scripted response".to_string())))
    }
}

fn write_test_gguf(path: &Path, total_bytes: usize) {
    let mut buf = vec![0u8; total_bytes.max(24)];
    buf[0..4].copy_from_slice(b"GGUF");
    buf[4..8].copy_from_slice(&3u32.to_le_bytes());
    buf[8..16].copy_from_slice(&0u64.to_le_bytes());
    buf[16..24].copy_from_slice(&0u64.to_le_bytes());
    fs::write(path, buf).expect("write gguf header");
}

#[tokio::test]
async fn pre_mutation_guard_smart_default_rollback_fail_closed_and_audit_chain() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open sqlite");

    // 1. Safe small Trash clean skips snapshot under SmartDefault.
    let small_safe = home.join("small_safe.log");
    fs::write(&small_safe, b"safe cache data").expect("write safe file");

    let cfg = BroomieConfig {
        pre_mutation_policy: PreMutationSnapshotPolicy {
            mode: PreMutationMode::SmartDefault,
            preferred_provider: Some(PreMutationSnapshotProvider::CowVault),
            ..Default::default()
        },
        ..Default::default()
    };
    let backend = RealCoreBackend::with_context(
        PlatformProfile::detect(),
        paths.clone(),
        cfg.clone(),
        Some(db),
    )
    .expect("real backend")
    .with_pre_mutation_runner(Arc::new(NoLiveOsSnapshotRunner));

    let trash_dir = home.join(".local/share/Trash/files");
    let prev_xdg_data = std::env::var_os("XDG_DATA_HOME");
    let safe_res = exec_all(
        &backend,
        CoreCommand::CleanItems {
            items: vec![make_clean_item(
                "safe-1",
                small_safe.clone(),
                15,
                RiskLevel::Safe,
            )],
            mode: DeletionMode::Permanent,
            allow_active: true,
        },
    )
    .await
    .expect("permanent clean succeeds");
    assert!(
        matches!(safe_res.last(), Some(CoreEvent::CleanCompleted(_))),
        "expected CleanCompleted"
    );
    assert!(!small_safe.exists(), "permanent delete must remove target");
    let _ = prev_xdg_data;
    let _ = trash_dir;

    // Permanent deletion triggers SmartDefault Auto-CoW-Vault snapshot & stores SnapshotRef in SQLite!
    let verify_db = StorageDb::open(&paths.broomie_telemetry_db()).expect("reopen sqlite");
    let logs = verify_db.list_audit_logs(10).expect("list audit logs");
    assert_eq!(logs.len(), 1);
    let snap_json = verify_db
        .get_audit_snapshot_ref(logs[0].id.unwrap())
        .expect("fetch snapshot_ref")
        .expect("SmartDefault permanent delete must persist SnapshotRef");
    let snap_ref: SnapshotRef =
        serde_json::from_str(&snap_json).expect("deserialize persisted SnapshotRef");
    // Pin CowVault in this test so CI never hits OS-global single-writer VSS / native
    // snapshot services under parallel test execution.
    assert_eq!(snap_ref.provider, PreMutationSnapshotProvider::CowVault);

    // 2. RollbackPreMutationSnapshot restores deleted target file byte-for-byte.
    let rb_events = exec_all(
        &backend,
        CoreCommand::RollbackPreMutationSnapshot {
            snapshot_ref: snap_ref,
        },
    )
    .await
    .expect("rollback command succeeds");
    assert!(matches!(
        rb_events.last(),
        Some(CoreEvent::PreMutationSnapshotRolledBack(r)) if r.succeeded
    ));
    assert_eq!(
        fs::read(&small_safe).expect("restored content"),
        b"safe cache data"
    );

    // 3. ApplyOptimization with Caution risk protects target SQLite DB and records snapshot_ref.
    let safari_dir = home.join("Library/Safari");
    fs::create_dir_all(&safari_dir).expect("mkdir Library/Safari");
    let opt_db_path = safari_dir.join("History.db");
    let opt_sqlite = rusqlite::Connection::open(&opt_db_path).expect("open opt sqlite");
    opt_sqlite
        .execute_batch("CREATE TABLE t(x INTEGER); INSERT INTO t VALUES (1);")
        .expect("seed opt db");
    drop(opt_sqlite);

    let rec = OptimizationRecommendation {
        id: "opt.macos.sqlite_vacuum:safari_history".to_string(),
        title: "Vacuum Safari History SQLite DB".to_string(),
        category: OptimizationCategory::Storage,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        summary: OptimizationSummary {
            root_cause: "Fragmented test SQLite db".to_string(),
            evidence: vec!["test".to_string()],
            why_it_matters: "test".to_string(),
            expected_outcome: "vacuums test db".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "sqlite3".to_string(),
            args: vec![
                opt_db_path.to_string_lossy().into_owned(),
                "VACUUM;".to_string(),
            ],
            requires_elevation: None,
        },
        reversible: true,
    };
    let opt_events = exec_all(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(rec.clone()),
            dry_run: false,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await
    .expect("apply optimization returns event");
    assert!(matches!(
        opt_events.last(),
        Some(CoreEvent::OptimizationApplied(_))
    ));
    let opt_logs = verify_db
        .list_audit_logs(10)
        .expect("list audit logs after opt");
    let opt_row = opt_logs
        .iter()
        .find(|r| r.cleaner_id == "opt.macos.sqlite_vacuum:safari_history")
        .expect("optimization audit record present");
    assert!(
        verify_db
            .get_audit_snapshot_ref(opt_row.id.unwrap())
            .expect("opt snapshot ref query")
            .is_some(),
        "ApplyOptimization must persist pre-mutation SnapshotRef into audit_logs.snapshot_ref"
    );

    // 4. DeduplicateGroupZeroLoss protects targets when ForceSnapshot / Permanent / Reflink.
    let keep_file = home.join("dup_keep.bin");
    let drop_file = home.join("dup_drop.bin");
    fs::write(&keep_file, vec![0x42u8; 4096]).expect("write keep");
    fs::write(&drop_file, vec![0x42u8; 4096]).expect("write drop");
    let dedupe_events = exec_all(
        &backend,
        CoreCommand::DeduplicateGroupZeroLoss {
            keep: keep_file.clone(),
            targets: vec![drop_file.clone()],
            action: DedupeAction::Hardlink,
            dry_run: false,
        },
    )
    .await
    .expect("zero loss hardlink dedupe succeeds");
    assert!(matches!(
        dedupe_events.last(),
        Some(CoreEvent::ZeroLossDedupeCompleted(_))
    ));

    // 5. VerifyAuditChain confirms unbroken BLAKE3 ledger across all operations.
    let chain_events = exec_all(&backend, CoreCommand::VerifyAuditChain)
        .await
        .expect("verify audit chain");
    match chain_events.last() {
        Some(CoreEvent::AuditChainVerified(rep)) => {
            assert!(rep.valid, "audit chain must verify valid: {:?}", rep);
            assert!(rep.verified_entries >= 3);
        }
        other => panic!("unexpected event for VerifyAuditChain: {other:?}"),
    }

    // 6. Fail-closed on required snapshot failure + NoSnapshot explicit bypass.
    let guarded_file = home.join("must_not_delete_on_fail.txt");
    fs::write(&guarded_file, b"precious").expect("write precious");
    let fail_cfg = BroomieConfig {
        pre_mutation_policy: PreMutationSnapshotPolicy {
            mode: PreMutationMode::SmartDefault,
            allow_cow_vault_fallback: false,
            preferred_provider: Some(PreMutationSnapshotProvider::BtrfsDirect),
            ..Default::default()
        },
        ..Default::default()
    };
    let fail_backend =
        RealCoreBackend::with_context(PlatformProfile::detect(), paths.clone(), fail_cfg, None)
            .expect("fail backend")
            .with_pre_mutation_runner(Arc::new(FailingBtrfsRunner));

    let opt_fail_res = exec_all(
        &fail_backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(rec),
            dry_run: false,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await;
    assert!(
        opt_fail_res.is_err(),
        "failed required pre-mutation snapshot must abort ApplyOptimization fail-closed"
    );

    let fail_res = exec_all(
        &fail_backend,
        CoreCommand::CleanItems {
            items: vec![make_clean_item(
                "caution-1",
                guarded_file.clone(),
                8,
                RiskLevel::Caution,
            )],
            mode: DeletionMode::Permanent,
            allow_active: true,
        },
    )
    .await;
    assert!(
        fail_res.is_err(),
        "failed required pre-mutation snapshot must abort mutation fail-closed"
    );
    assert!(
        guarded_file.exists(),
        "fail-closed abort must leave target untouched on disk"
    );

    let bypass_cfg = BroomieConfig {
        pre_mutation_policy: PreMutationSnapshotPolicy {
            mode: PreMutationMode::NoSnapshot,
            allow_cow_vault_fallback: false,
            preferred_provider: Some(PreMutationSnapshotProvider::BtrfsDirect),
            ..Default::default()
        },
        ..Default::default()
    };
    let bypass_backend =
        RealCoreBackend::with_context(PlatformProfile::detect(), paths, bypass_cfg, None)
            .expect("bypass backend")
            .with_pre_mutation_runner(Arc::new(FailingBtrfsRunner));

    exec_all(
        &bypass_backend,
        CoreCommand::CleanItems {
            items: vec![make_clean_item(
                "caution-2",
                guarded_file.clone(),
                8,
                RiskLevel::Caution,
            )],
            mode: DeletionMode::Permanent,
            allow_active: true,
        },
    )
    .await
    .expect("NoSnapshot mode must bypass failed snapshot");
    assert!(!guarded_file.exists());
}

#[tokio::test]
async fn smart_default_dev_project_clean_skips_auto_cow_vault_and_deletes_multi_thousand_file_target()
 {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let target_dir = home.join("workspace/demo_crate/target");
    let deps_dir = target_dir.join("debug/deps");
    fs::create_dir_all(&deps_dir).expect("mkdir target/debug/deps");

    // Simulate a multi-thousand-file Rust `target/` directory.
    let file_count = 2_500usize;
    let mut total_bytes = 0u64;
    for idx in 0..file_count {
        let p = deps_dir.join(format!("crate_{idx:04}.rmeta"));
        let data = b"rust-artifact";
        fs::write(&p, data).expect("write artifact");
        total_bytes += data.len() as u64;
    }

    let paths = StandardPaths::for_home(home.clone());
    let cfg = BroomieConfig {
        pre_mutation_policy: PreMutationSnapshotPolicy {
            mode: PreMutationMode::SmartDefault,
            ..Default::default()
        },
        ..Default::default()
    };
    let backend =
        RealCoreBackend::with_context(PlatformProfile::detect(), paths.clone(), cfg, None)
            .expect("real backend")
            .with_pre_mutation_runner(Arc::new(FailingBtrfsRunner));

    let mut dev_item = make_clean_item(
        "dev-target",
        target_dir.clone(),
        total_bytes,
        RiskLevel::Moderate,
    );
    dev_item.category = CleanerCategory::DevProject;
    dev_item.file_count = file_count as u64;

    let started = std::time::Instant::now();
    let events = exec_all(
        &backend,
        CoreCommand::CleanItems {
            items: vec![dev_item],
            mode: DeletionMode::Permanent,
            allow_active: true,
        },
    )
    .await
    .expect("SmartDefault DevProject permanent clean must succeed without Auto-CoW-Vault");
    let elapsed = started.elapsed();

    assert!(
        matches!(events.last(), Some(CoreEvent::CleanCompleted(summary)) if summary.succeeded_count == 1),
        "expected CleanCompleted with succeeded_count == 1, got {events:?}"
    );
    assert!(
        !target_dir.exists(),
        "simulated target/ directory must actually be removed from disk"
    );
    let vault_dir = paths.data_dir.join("pre_mutation_vault");
    assert!(
        !vault_dir.exists()
            || fs::read_dir(&vault_dir)
                .expect("read vault")
                .next()
                .is_none(),
        "Auto-CoW-Vault must remain empty for SmartDefault DevProject/DevGlobal cleans"
    );
    assert!(
        elapsed.as_secs() < 15,
        "deleting 2,500-file target/ without Auto-CoW-Vault should finish promptly, took {elapsed:?}"
    );
}

#[tokio::test]
async fn smart_default_ai_agent_cache_over_vault_file_cap_succeeds_but_caution_fails_closed() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let scratch_dir = home.join(".gemini/antigravity-cli/brain/demo/scratch");
    fs::create_dir_all(&scratch_dir).expect("mkdir scratch");

    let file_count = 10_001usize;
    let mut total_bytes = 0u64;
    for idx in 0..file_count {
        let p = scratch_dir.join(format!("blob_{idx:05}.bin"));
        fs::write(&p, b"x").expect("write scratch blob");
        total_bytes += 1;
    }

    let paths = StandardPaths::for_home(home.clone());
    let cfg = BroomieConfig {
        pre_mutation_policy: PreMutationSnapshotPolicy {
            mode: PreMutationMode::SmartDefault,
            ..Default::default()
        },
        ..Default::default()
    };
    let backend =
        RealCoreBackend::with_context(PlatformProfile::detect(), paths.clone(), cfg, None)
            .expect("real backend")
            .with_pre_mutation_runner(Arc::new(FailingBtrfsRunner));

    let mut caution_item = make_clean_item(
        "ai-caution",
        scratch_dir.clone(),
        total_bytes,
        RiskLevel::Caution,
    );
    caution_item.category = CleanerCategory::AiAgent;
    caution_item.file_count = file_count as u64;

    // Caution AI data still requires a snapshot; over the hard file cap it must fail closed with
    // an actionable file-count refusal (not an I/O error) and delete nothing.
    let err = exec_all(
        &backend,
        CoreCommand::CleanItems {
            items: vec![caution_item],
            mode: DeletionMode::Permanent,
            allow_active: true,
        },
    )
    .await
    .expect_err("Caution AI clean over 10k files must refuse to delete without a snapshot");
    let msg = err.to_string();
    assert!(
        msg.contains("maximum file count limit of 10000 files")
            && msg.contains("Nothing was deleted")
            && msg.contains("smaller subset"),
        "unexpected refusal: {msg}"
    );
    assert!(
        scratch_dir.join("blob_00000.bin").exists(),
        "refused clean must leave target untouched"
    );

    // Regenerable AiAgent caches are exempt from Auto-CoW-Vault under SmartDefault, so the same
    // 10k-file target cleans without hitting the vault file-count cap.
    let mut safe_item =
        make_clean_item("ai-safe", scratch_dir.clone(), total_bytes, RiskLevel::Safe);
    safe_item.category = CleanerCategory::AiAgent;
    safe_item.file_count = file_count as u64;

    let events = exec_all(
        &backend,
        CoreCommand::CleanItems {
            items: vec![safe_item],
            mode: DeletionMode::Permanent,
            allow_active: true,
        },
    )
    .await
    .expect("SmartDefault AiAgent cache clean over 10k files must not fail on vault cap");
    assert!(
        matches!(events.last(), Some(CoreEvent::CleanCompleted(summary)) if summary.succeeded_count == 1),
        "expected CleanCompleted with succeeded_count == 1, got {events:?}"
    );
    assert!(!scratch_dir.exists(), "scratch cache must be removed");
    let vault_dir = paths.data_dir.join("pre_mutation_vault");
    assert!(
        !vault_dir.exists()
            || fs::read_dir(&vault_dir)
                .expect("read vault")
                .next()
                .is_none(),
        "Auto-CoW-Vault must remain empty for SmartDefault AiAgent cache cleans"
    );
}

#[tokio::test]
async fn smart_default_mixed_multi_root_and_cross_fs_regular_cleaner_deletes_all_items() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let sibling_cache = tmp.path().join("sibling_cache");
    let home_caution_dir = home.join(".config/sample_app");
    fs::create_dir_all(&sibling_cache).expect("mkdir sibling_cache");
    fs::create_dir_all(&home_caution_dir).expect("mkdir home_caution_dir");

    let home_caution = home_caution_dir.join("session.db");
    let sibling_file = sibling_cache.join("cache_blob.bin");
    fs::write(&home_caution, b"precious-user-caution-data").expect("write caution");
    fs::write(&sibling_file, b"sibling-root-cache").expect("write sibling");

    // When available on Linux, also include a file on a distinct filesystem/ephemeral temp root
    // relative to a non-`/tmp` vault root if `CARGO_TARGET_DIR` / workspace dir differs from `/tmp`.
    let paths = StandardPaths::for_home(home.clone());
    let cfg = BroomieConfig {
        pre_mutation_policy: PreMutationSnapshotPolicy {
            mode: PreMutationMode::SmartDefault,
            ..Default::default()
        },
        ..Default::default()
    };
    let backend =
        RealCoreBackend::with_context(PlatformProfile::detect(), paths.clone(), cfg, None)
            .expect("real backend")
            .with_pre_mutation_runner(Arc::new(FailingBtrfsRunner));

    let items = vec![
        make_clean_item("sibling-1", sibling_file.clone(), 18, RiskLevel::Safe),
        make_clean_item("caution-1", home_caution.clone(), 26, RiskLevel::Caution),
    ];

    let events = exec_all(
        &backend,
        CoreCommand::CleanItems {
            items,
            mode: DeletionMode::Permanent,
            allow_active: true,
        },
    )
    .await
    .expect("mixed multi-root regular Cleaner batch must succeed instead of failing closed");

    assert!(
        matches!(events.last(), Some(CoreEvent::CleanCompleted(summary)) if summary.succeeded_count == 2),
        "expected both items deleted, got {events:?}"
    );
    assert!(!sibling_file.exists(), "sibling root item must be deleted");
    assert!(!home_caution.exists(), "home caution item must be deleted");
}

#[tokio::test]
async fn smart_default_clean_with_real_cross_fs_tmp_and_home_root_succeeds() {
    // Only exercises real cross-device `/tmp` + non-`/tmp` home when they sit on different mounts.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let Some(target_parent) = manifest_dir.parent().and_then(Path::parent) else {
        return;
    };
    let scratch_base = target_parent.join("target/tmp_cross_fs_test");
    fs::create_dir_all(&scratch_base).expect("mkdir scratch_base");
    let home_tmp = tempfile::tempdir_in(&scratch_base).expect("tempdir in workspace target");
    let os_tmp = tempdir().expect("os tempdir");

    let home = home_tmp.path().join("home");
    let home_caution_dir = home.join(".cache/app");
    fs::create_dir_all(&home_caution_dir).expect("mkdir home_caution_dir");

    let tmp_junk = os_tmp.path().join("ephemeral_cleaner_item.tmp");
    let home_caution = home_caution_dir.join("caution_state.bin");
    fs::write(&tmp_junk, b"ephemeral-tmp-junk").expect("write tmp_junk");
    fs::write(&home_caution, b"home-caution-state").expect("write home_caution");

    let paths = StandardPaths::for_home(home.clone());
    let cfg = BroomieConfig {
        pre_mutation_policy: PreMutationSnapshotPolicy {
            mode: PreMutationMode::SmartDefault,
            ..Default::default()
        },
        ..Default::default()
    };
    let backend =
        RealCoreBackend::with_context(PlatformProfile::detect(), paths.clone(), cfg, None)
            .expect("real backend")
            .with_pre_mutation_runner(Arc::new(FailingBtrfsRunner));

    let items = vec![
        make_clean_item("tmp-item", tmp_junk.clone(), 18, RiskLevel::Safe),
        make_clean_item("home-caution", home_caution.clone(), 18, RiskLevel::Caution),
    ];

    let events = exec_all(
        &backend,
        CoreCommand::CleanItems {
            items,
            mode: DeletionMode::Permanent,
            allow_active: true,
        },
    )
    .await
    .expect("mixed cross-FS /tmp + $HOME Cleaner batch must delete all items under SmartDefault");

    assert!(
        matches!(events.last(), Some(CoreEvent::CleanCompleted(summary)) if summary.succeeded_count == 2),
        "expected both cross-FS items deleted, got {events:?}"
    );
    assert!(
        !tmp_junk.exists(),
        "/tmp item must be deleted by SafetyGuard"
    );
    assert!(
        !home_caution.exists(),
        "$HOME caution item must be deleted after Auto-CoW-Vault backup"
    );
}

#[tokio::test]
async fn prune_vault_expired_and_daemon_maintenance_prune_pre_mutation_vault_and_reconcile_registry()
 {
    struct FutureRunner(chrono::DateTime<Utc>);
    impl PreMutationCommandRunner for FutureRunner {
        fn detect_target_fs(&self, target_root: &Path) -> Result<DetectedTargetFs, RecoveryError> {
            Ok(DetectedTargetFs {
                fs_type: "btrfs".to_string(),
                mount_point: target_root.to_path_buf(),
                source: "/dev/loop99".to_string(),
            })
        }
        fn run_command(
            &self,
            _program: &str,
            _args: &[String],
        ) -> Result<SnapshotCommandOutput, RecoveryError> {
            Err(RecoveryError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "simulated native unavailable",
            )))
        }
        fn create_windows_restore_point(&self, _desc: &str) -> Result<i64, RecoveryError> {
            Err(RecoveryError::UnsupportedFilesystem("mock".into()))
        }
        fn now_utc(&self) -> chrono::DateTime<Utc> {
            self.0
        }
    }

    // 1. PruneVaultExpired works even when SQLite storage is None (0 recovery-vault items),
    // sweeping orphaned pre_mutation_vault payloads and reconciling dead broomie_snapshots.json refs.
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    let vault_root = paths.data_dir.join("pre_mutation_vault");
    fs::create_dir_all(&vault_root).expect("mkdir vault_root");
    let orphan_payload = vault_root.join("vault-legacy-orphan_blob.bin");
    fs::write(&orphan_payload, vec![0x5Au8; 128]).expect("write orphan payload");

    let dead_ref = SnapshotRef {
        provider: PreMutationSnapshotProvider::CowVault,
        id: format!("vault:pmv-missing-1@{}", vault_root.display()),
        created_at_ms: Utc::now().timestamp_millis() - 100_000,
        label: "dead-batch".into(),
        target_root: home.clone(),
        rollback_supported: true,
    };
    broomie_core::recovery::vault::record_cow_vault_tracked_snapshot(
        &paths.state_dir,
        &dead_ref,
        &vault_root,
    )
    .expect("seed dead snapshot ref");

    let backend_no_db = RealCoreBackend::with_context(
        PlatformProfile::detect(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("backend without db")
    .with_pre_mutation_runner(Arc::new(FutureRunner(
        Utc::now() + chrono::Duration::hours(2),
    )));

    let events = exec_all(&backend_no_db, CoreCommand::PruneVaultExpired)
        .await
        .expect("PruneVaultExpired must succeed even without SQLite storage");
    match events.last() {
        Some(CoreEvent::VaultPruned(summary)) => {
            assert!(
                summary.removed_count >= 2,
                "expected swept orphan + reconciled dead ref, got {summary:?}"
            );
            assert_eq!(summary.freed_bytes, 128);
        }
        other => panic!("expected CoreEvent::VaultPruned, got {other:?}"),
    }
    assert!(!orphan_payload.exists(), "legacy orphan must be removed");
    let read_registry_ids = || -> Vec<String> {
        let raw = fs::read_to_string(paths.state_dir.join("broomie_snapshots.json"))
            .expect("read reconciled registry");
        let parsed: serde_json::Value =
            serde_json::from_str(&raw).expect("parse reconciled registry json");
        parsed["snapshots"]
            .as_array()
            .expect("snapshots array")
            .iter()
            .filter_map(|entry| entry["snapshot_ref"]["id"].as_str().map(str::to_string))
            .collect()
    };
    let reg_ids = read_registry_ids();
    assert!(
        !reg_ids.contains(&dead_ref.id),
        "dead CowVault ref must be pruned from broomie_snapshots.json: {reg_ids:?}"
    );

    // 2. Daemon maintenance (`run_db_maintenance_once`) automatically prunes stale pre-mutation
    // vault artifacts and reconciles `broomie_snapshots.json` even when no clean runs.
    let orphan_staging = vault_root.join(".staging-aborted-42_tmp.bin");
    fs::write(&orphan_staging, vec![0xCCu8; 64]).expect("write stale staging");
    broomie_core::recovery::vault::record_cow_vault_tracked_snapshot(
        &paths.state_dir,
        &dead_ref,
        &vault_root,
    )
    .expect("re-seed dead ref");

    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open sqlite");
    let daemon_backend = RealCoreBackend::with_context(
        PlatformProfile::detect(),
        paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )
    .expect("daemon backend")
    .with_pre_mutation_runner(Arc::new(FutureRunner(
        Utc::now() + chrono::Duration::hours(2),
    )));

    let pruned = broomie_core::daemon::server::run_db_maintenance_once(&daemon_backend, 30)
        .await
        .expect("daemon maintenance succeeds");
    assert!(
        pruned >= 2,
        "expected daemon maintenance to prune staging orphan + dead ref, got {pruned}"
    );
    assert!(!orphan_staging.exists(), "stale staging must be removed");
    let reg_ids_after_daemon = read_registry_ids();
    assert!(
        !reg_ids_after_daemon.contains(&dead_ref.id),
        "dead CowVault ref must be pruned after daemon maintenance: {reg_ids_after_daemon:?}"
    );
}

#[test]
fn llm_orchestration_access_class_migration_secrets_and_safety_clamp() {
    // 1. AccessClass verification across M3 + ExplainEntity split.
    assert_eq!(
        CoreCommand::ExplainEntity {
            kind: ExplainerKind::Process,
            identifier: "cron".to_string(),
            detail: None,
            use_ai_fallback: false,
        }
        .command_policy()
        .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::ExplainEntity {
            kind: ExplainerKind::Process,
            identifier: "unknown_daemon".to_string(),
            detail: None,
            use_ai_fallback: true,
        }
        .command_policy()
        .access_class,
        AccessClass::Credentialed
    );
    assert_eq!(
        CoreCommand::TestLlmProfile {
            profile_id: "p1".to_string()
        }
        .command_policy()
        .access_class,
        AccessClass::Credentialed
    );
    assert_eq!(
        CoreCommand::ListLlmModels {
            profile_id: "p1".to_string()
        }
        .command_policy()
        .access_class,
        AccessClass::Credentialed
    );
    assert_eq!(
        CoreCommand::VerifyAuditChain.command_policy().access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::AuditBackups.command_policy().access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::AssessAiModelsVramFit
            .command_policy()
            .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::EvaluateAgentQuotas
            .command_policy()
            .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::DedupeAiModelWeights {
            clusters: None,
            dry_run: false
        }
        .command_policy()
        .access_class,
        AccessClass::Mutating
    );

    // 2. Diagnostics secret redaction covers new M3 BYOK token prefixes & headers/query keys.
    let noisy = "header x-goog-api-key: AIzaTestHeader123 url https://x?key=AIzaQueryKey999 \
        tok1=gsk_1234567890 tok2=xai-abcdef123456 tok3=ABSKazureKey999 tok4=hf_token123456 \
        explainer_byok_api_key = \"sk-legacy-999\"";
    let redacted = redact_diagnostic_text(noisy, true);
    for secret in [
        "AIzaTestHeader123",
        "AIzaQueryKey999",
        "gsk_1234567890",
        "xai-abcdef123456",
        "ABSKazureKey999",
        "hf_token123456",
        "sk-legacy-999",
    ] {
        assert!(!redacted.contains(secret), "secret leaked: {secret}");
    }

    // 3. One-time legacy migration scrubs plaintext key from BroomieConfig TOML & writes keychain.
    let keychain = MockKeychainBackend::new();
    let mut cfg = BroomieConfig {
        explainer_ai_opt_in: true,
        explainer_byok_api_key: Some("sk-proj-secret-legacy-123456".to_string()),
        ..Default::default()
    };
    let outcome = migrate_legacy_explainer_to_llm(&mut cfg, &keychain, true).expect("migrate");
    assert!(outcome.migrated_openai_profile);
    assert!(outcome.migrated_keychain_secret);
    let migrated_prof = cfg.llm.active_profile().expect("migrated active profile");
    let resolved_key = resolve_profile_api_key(migrated_prof, &keychain, |_| None)
        .expect("resolve")
        .expect("present in keychain");
    assert_eq!(resolved_key.as_str(), "sk-proj-secret-legacy-123456");
    let serialized = toml::to_string_pretty(&cfg).expect("serialize toml");
    assert!(!serialized.contains("sk-proj-secret-legacy-123456"));

    // 4. TestLlmProfile, ListLlmModels, and Explainer AI safety clamp (`safe_to_disable_or_clean = false`).
    let custom_prof = LlmProfile {
        id: "openai-resp".to_string(),
        display_name: "OpenAI Responses".to_string(),
        preset_id: None,
        protocol: LlmProtocol::OpenAiResponses,
        auth_kind: LlmAuthKind::Bearer,
        endpoint: "https://api.openai.com/v1".to_string(),
        model: "gpt-4o-mini".to_string(),
        azure_deployment: None,
        azure_api_version: None,
        api_key_env: None,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        allowed_cidrs: Vec::new(),
        structured_mode: LlmStructuredMode::Auto,
        ..Default::default()
    };
    store_profile_api_key(&keychain, "openai-resp", "sk-live-test-abc").expect("store key");
    let runtime_cfg = BroomieConfig {
        explainer_ai_opt_in: true,
        llm: LlmConfig {
            enabled: true,
            active_profile_id: Some("openai-resp".to_string()),
            profiles: vec![custom_prof],
            ..Default::default()
        },
        ..Default::default()
    };

    let explain_json = serde_json::json!({
        "id": "resp_1",
        "model": "gpt-4o-mini",
        "output": [{
            "type": "message",
            "content": [{
                "type": "output_text",
                "text": serde_json::json!({
                    "title": "mystery-worker",
                    "summary": "Unknown helper",
                    "category": "process",
                    "safety_notes": "Inspect before acting",
                    "safe_to_disable_or_clean": true
                }).to_string()
            }]
        }]
    });
    let models_json = serde_json::json!({
        "data": [{ "id": "gpt-4o-mini" }, { "id": "gpt-4.1-mini" }]
    });

    let transport = ScriptedTransport::new(vec![
        Ok(LlmTransportResponse {
            status: 200,
            headers: Vec::new(),
            body: serde_json::to_vec(&models_json).unwrap(),
        }),
        Ok(LlmTransportResponse {
            status: 200,
            headers: Vec::new(),
            body: serde_json::to_vec(&models_json).unwrap(),
        }),
        Ok(LlmTransportResponse {
            status: 200,
            headers: Vec::new(),
            body: serde_json::to_vec(&explain_json).unwrap(),
        }),
    ]);

    let probe = test_llm_profile_with(
        &runtime_cfg,
        "openai-resp",
        &keychain,
        &transport,
        &CancellationToken::new(),
    )
    .expect("test profile");
    assert!(probe.ok);
    assert!(probe.detail.contains("/models"));

    let (resolved_id, models) = list_llm_models_with(
        &runtime_cfg,
        "",
        &keychain,
        &transport,
        &CancellationToken::new(),
    )
    .expect("list models");
    assert_eq!(resolved_id, "openai-resp");
    assert_eq!(models.len(), 2);

    let tmp = tempdir().expect("tmp");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let client = LlmClient::new(&keychain, &transport);
    let explained = explain_entity_with_client(
        ExplainerKind::Process,
        "totally_unknown_proc_xyz",
        None,
        true,
        &runtime_cfg,
        &paths,
        &client,
        &CancellationToken::new(),
    );
    assert!(explained.used_network);
    assert!(
        !explained.safe_to_disable_or_clean,
        "Rust MUST unconditionally clamp LLM safe_to_disable_or_clean = false"
    );
}

#[tokio::test]
async fn track_ab_commands_backup_health_vram_fit_and_two_tier_headless_quota_tick() {
    let tmp = tempdir().expect("tmp");
    let home = tmp.path().join("home");
    let cache_dir = home.join("agent-cache");
    fs::create_dir_all(&cache_dir).expect("mkdir cache_dir");
    let stale_cache_file = cache_dir.join("old-run.log");
    fs::write(&stale_cache_file, vec![b'A'; 512]).expect("write cache file");

    let paths = StandardPaths::for_home(home.clone());
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");

    let quota_policy = AgentQuotaPolicy {
        extra_cache_roots: vec![("broomie-test-harness".to_string(), cache_dir.clone())],
        ..Default::default()
    }
    .with_rule(HarnessQuotaRule {
        harness_id: "broomie-test-harness".to_string(),
        max_cache_bytes: 64,
        enforce_active_pid_guard: false,
        enforce_dirty_git_guard: false,
        ..Default::default()
    });

    let cfg = BroomieConfig {
        agent_quota_policy: quota_policy,
        agent_quota_guard_enabled: true,
        ..Default::default()
    };

    let backend =
        RealCoreBackend::with_context(PlatformProfile::detect(), paths.clone(), cfg, Some(db))
            .expect("real backend");

    // 1. AuditBackups command & BackupHealthReport surfacing in SystemHealthScore.
    let backup_events = exec_all(&backend, CoreCommand::AuditBackups)
        .await
        .expect("audit backups");
    assert!(matches!(
        backup_events.last(),
        Some(CoreEvent::BackupsAudited(_))
    ));

    let res_snap = ResourceMonitor::new().expect("resource monitor").sample();
    let stale_backup_report = BackupHealthReport {
        audited_at: Utc::now(),
        providers: vec![BackupProviderStatus {
            provider: BackupProviderKind::Restic,
            detected: true,
            config_or_repo_path: Some(home.join("restic-repo")),
            cache_path: None,
            cache_bytes: 0,
            latest_backup_at: None,
            latest_backup_age_hours: Some(240.0),
            is_stale: true,
            stale_locks: Vec::new(),
            notes: vec!["stale restic snapshot".to_string()],
        }],
        freshest_backup_age_hours: Some(240.0),
        stale_providers: vec![BackupProviderKind::Restic],
        stale_locks: Vec::new(),
        oversized_caches: Vec::new(),
        readiness_score: 35,
        pre_clean_warning: Some("Backup stale (>240h)".to_string()),
        coverage_audit: None,
    };
    let scored =
        compute_health_score_with_backups(&res_snap, 0, None, &[], Some(&stale_backup_report));
    let br = scored.backup_readiness.expect("backup_readiness attached");
    assert_eq!(
        br.pre_clean_warning.as_deref(),
        Some("Backup stale (>240h)")
    );
    assert!(scored.warnings.iter().any(|w| w.contains("Backup stale")));

    // 2. AssessAiModelsVramFit command + Apple Silicon 85% unified memory math.
    let vram_events = exec_all(&backend, CoreCommand::AssessAiModelsVramFit)
        .await
        .expect("assess ai models vram fit");
    assert!(matches!(
        vram_events.last(),
        Some(CoreEvent::AiModelsVramAssessed(_))
    ));

    let gguf_dir = home.join("gguf");
    fs::create_dir_all(&gguf_dir).expect("mkdir gguf");
    let gguf_file = gguf_dir.join("llama-3-8b-Q4_K_M.gguf");
    write_test_gguf(&gguf_file, 1024);
    let models = vec![AiModelEntry {
        id: "m1".to_string(),
        runtime: AiModelRuntime::Ollama,
        model_name: "llama3:8b-q4_k_m".to_string(),
        quant: Some("Q4_K_M".to_string()),
        size_bytes: 1024,
        last_used: None,
        path: gguf_file.clone(),
        blob_paths: vec![gguf_file.clone()],
        sha256: None,
        is_orphan: false,
    }];
    let apple_sensors = DeepSensorsSnapshot {
        captured_at: Utc::now(),
        platform: "macos".to_string(),
        apple_silicon: Some(Default::default()),
        linux_psi: None,
        gpus: Vec::new(),
        process_gpu_usage: Vec::new(),
        npu: None,
        notes: Vec::new(),
        fans: Vec::new(),
        thermal_throttle: broomie_monitor::ThermalThrottleState::Unknown,
        fanless_hint: false,
    };
    let unified_report =
        assess_ai_models_vram_from_parts(&models, &apple_sensors, Some(16 * 1024 * 1024 * 1024));
    assert!(unified_report.budget.is_unified_memory);
    assert_eq!(unified_report.assessments.len(), 1);
    assert_eq!(
        unified_report.assessments[0].fit_status,
        VramFitStatus::FitsInVram
    );

    let small_gpu_sensors = DeepSensorsSnapshot {
        captured_at: Utc::now(),
        platform: "linux".to_string(),
        apple_silicon: None,
        linux_psi: None,
        gpus: vec![GpuDeviceTelemetry {
            card: "card0".to_string(),
            vendor: "nvidia".to_string(),
            busy_percent: None,
            vram_used_bytes: None,
            vram_total_bytes: Some(128),
            temp_celsius: None,
            ..Default::default()
        }],
        process_gpu_usage: Vec::new(),
        npu: None,
        notes: Vec::new(),
        fans: Vec::new(),
        thermal_throttle: broomie_monitor::ThermalThrottleState::Unknown,
        fanless_hint: false,
    };
    let tiny_report = assess_ai_models_vram_from_parts(&models, &small_gpu_sensors, Some(256));
    assert_eq!(
        tiny_report.assessments[0].fit_status,
        VramFitStatus::Oversized
    );

    // 3. DedupeAiModelWeights dry_run over explicit identical clusters.
    let dup_a = gguf_dir.join("weights_a.bin");
    let dup_b = gguf_dir.join("weights_b.bin");
    fs::write(&dup_a, vec![0x5Au8; 2048]).expect("write dup_a");
    fs::write(&dup_b, vec![0x5Au8; 2048]).expect("write dup_b");
    let cluster = AiModelDuplicateCluster {
        sha256_or_key: "deadbeef".to_string(),
        size_bytes: 2048,
        reclaimable_bytes: 2048,
        entries: vec![
            AiModelEntry {
                id: "d1".to_string(),
                runtime: AiModelRuntime::Ollama,
                model_name: "dup".to_string(),
                quant: None,
                size_bytes: 2048,
                last_used: None,
                path: dup_a.clone(),
                blob_paths: vec![dup_a],
                sha256: None,
                is_orphan: false,
            },
            AiModelEntry {
                id: "d2".to_string(),
                runtime: AiModelRuntime::LmStudio,
                model_name: "dup".to_string(),
                quant: None,
                size_bytes: 2048,
                last_used: None,
                path: dup_b.clone(),
                blob_paths: vec![dup_b],
                sha256: None,
                is_orphan: false,
            },
        ],
    };
    let dedupe_events = exec_all(
        &backend,
        CoreCommand::DedupeAiModelWeights {
            clusters: Some(vec![cluster]),
            dry_run: true,
        },
    )
    .await
    .expect("dedupe ai weights dry run");
    match dedupe_events.last() {
        Some(CoreEvent::AiModelWeightsDeduped(rep)) => {
            assert!(rep.dry_run);
            assert_eq!(rep.clusters_inspected, 1);
            assert_eq!(rep.dry_run_verified_files, 1);
        }
        other => panic!("unexpected event for DedupeAiModelWeights: {other:?}"),
    }

    // 4. EvaluateAgentQuotas + headless daemon tick (Two-Tier Model: 0 bytes deleted!).
    let quota_events = exec_all(&backend, CoreCommand::EvaluateAgentQuotas)
        .await
        .expect("evaluate agent quotas");
    match quota_events.last() {
        Some(CoreEvent::AgentQuotasEvaluated(rep)) => {
            assert!(!rep.reclaim_candidates.is_empty());
            assert!(rep.total_reclaimable_bytes >= 512);
        }
        other => panic!("unexpected event for EvaluateAgentQuotas: {other:?}"),
    }

    let proposal = backend
        .run_m3_agent_quota_tick()
        .await
        .expect("agent quota daemon tick")
        .expect("must generate signed cleanup proposal");
    assert!(proposal.uri.starts_with("broomie://plan/"));
    assert!(
        stale_cache_file.exists(),
        "Two-Tier Autonomous Model MUST NEVER delete files automatically (0 bytes auto-deleted)"
    );
    assert_eq!(
        fs::metadata(&stale_cache_file).unwrap().len(),
        512,
        "candidate payload bytes must remain 100% intact"
    );

    let verify_db = StorageDb::open(&paths.broomie_telemetry_db()).expect("reopen db");
    let stored = verify_db
        .list_signed_cleanup_proposals(10)
        .expect("list proposals");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].proposal_hash, proposal.proposal_hash);
    assert_eq!(stored[0].status, "pending");

    // Second tick while identical proposal is still pending must not emit duplicates.
    let second = backend
        .run_m3_agent_quota_tick()
        .await
        .expect("second tick ok");
    assert!(second.is_none());
}

#[tokio::test]
async fn mock_core_backend_supports_all_m3_commands() {
    let mock = MockCoreBackend::new();

    assert!(matches!(
        exec_all(&mock, CoreCommand::AuditBackups)
            .await
            .unwrap()
            .last(),
        Some(CoreEvent::BackupsAudited(_))
    ));
    assert!(matches!(
        exec_all(&mock, CoreCommand::VerifyAuditChain)
            .await
            .unwrap()
            .last(),
        Some(CoreEvent::AuditChainVerified(r)) if r.valid
    ));
    assert!(matches!(
        exec_all(&mock, CoreCommand::AssessAiModelsVramFit)
            .await
            .unwrap()
            .last(),
        Some(CoreEvent::AiModelsVramAssessed(_))
    ));
    assert!(matches!(
        exec_all(
            &mock,
            CoreCommand::DedupeAiModelWeights {
                clusters: None,
                dry_run: true
            }
        )
        .await
        .unwrap()
        .last(),
        Some(CoreEvent::AiModelWeightsDeduped(r)) if r.dry_run
    ));
    assert!(matches!(
        exec_all(&mock, CoreCommand::EvaluateAgentQuotas)
            .await
            .unwrap()
            .last(),
        Some(CoreEvent::AgentQuotasEvaluated(_))
    ));
    assert!(matches!(
        exec_all(
            &mock,
            CoreCommand::TestLlmProfile {
                profile_id: String::new()
            }
        )
        .await
        .unwrap()
        .last(),
        Some(CoreEvent::LlmProfileTested(r)) if r.ok
    ));
    assert!(matches!(
        exec_all(
            &mock,
            CoreCommand::ListLlmModels {
                profile_id: String::new()
            }
        )
        .await
        .unwrap()
        .last(),
        Some(CoreEvent::LlmModelsListed { models, .. }) if !models.is_empty()
    ));
    let dummy_ref = SnapshotRef {
        provider: PreMutationSnapshotProvider::CowVault,
        id: "snap-mock".to_string(),
        created_at_ms: 0,
        label: "mock".to_string(),
        target_root: PathBuf::from("/tmp"),
        rollback_supported: true,
    };
    assert!(matches!(
        exec_all(
            &mock,
            CoreCommand::RollbackPreMutationSnapshot {
                snapshot_ref: dummy_ref
            }
        )
        .await
        .unwrap()
        .last(),
        Some(CoreEvent::PreMutationSnapshotRolledBack(r)) if r.succeeded
    ));
}
