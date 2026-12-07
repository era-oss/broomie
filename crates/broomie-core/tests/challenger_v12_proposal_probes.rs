#![allow(clippy::expect_used)]

use std::fs;
use std::path::Path;

use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::{
    CanonicalProposalPayload, CleanupPlan, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    PROPOSAL_DEFAULT_TTL_SECS, PROPOSAL_KEY_FILENAME, PROPOSAL_URI_PREFIX, ProposalVerifyStatus,
    RealCoreBackend, SIGNATURE_KIND_BLAKE3_KEYED_DEVICE, SIGNATURE_KIND_UNSIGNED_NO_KEY,
    SafetyGuard, ScanProfile, build_cleanup_plan, build_signed_cleanup_proposal,
    ensure_proposal_device_key, proposal_from_storage_record, proposal_to_storage_record,
    verify_signed_cleanup_proposal, verify_signed_cleanup_proposal_at,
};
use broomie_platform::{PrivilegeLevel, StandardPaths};
use broomie_storage::StorageDb;
use chrono::Duration;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn make_paths(root: &Path) -> StandardPaths {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    fs::create_dir_all(&paths.cache_dir).expect("mkdir cache");
    paths
}

fn make_item(path: std::path::PathBuf, bytes: u64) -> CleanItem {
    CleanItem {
        id: "chal.cache.item".to_string(),
        cleaner_id: "test_cleaner".to_string(),
        category: CleanerCategory::System,
        label: "Challenger test cache".to_string(),
        path,
        allowed_root: None,
        size_bytes: bytes,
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
    }
}

#[test]
fn proposal_fails_closed_on_altered_target_path_deletion_mode_expiry_and_missing_key() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_paths(tmp.path());
    ensure_proposal_device_key(&paths).expect("create proposal.key");
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let cancel = CancellationToken::new();

    let safe_file = paths.cache_dir.join("safe.bin");
    let other_file = paths.cache_dir.join("other.bin");
    fs::write(&safe_file, b"12345678").expect("write safe");
    fs::write(&other_file, b"abcdefgh").expect("write other");

    let plan = build_cleanup_plan(
        ScanProfile::Quick,
        DeletionMode::Trash,
        vec![make_item(safe_file, 8)],
    )
    .expect("build plan");
    let signed = build_signed_cleanup_proposal(
        &paths,
        plan,
        DeletionMode::Trash,
        "broomie_mcp",
        "Clean cache",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build signed proposal");

    // 1. Altered target path in JSON -> HashMismatch
    let mut bad_path = signed.clone();
    bad_path.plan.items[0].path = other_file.clone();
    let res_path = verify_signed_cleanup_proposal(&paths, &guard, &bad_path, None, &cancel)
        .expect("verify bad path");
    assert_eq!(res_path.status, ProposalVerifyStatus::HashMismatch);
    assert!(!res_path.mac_verified);
    assert!(!res_path.can_apply);

    // 2. Altered target path WITH forged CleanupPlan SHA-256 & proposal_hash/URI -> SignatureMismatch
    let rebuilt_plan = build_cleanup_plan(
        ScanProfile::Quick,
        DeletionMode::Trash,
        vec![make_item(other_file, 8)],
    )
    .expect("rebuild plan");
    let mut forged_path = signed.clone();
    forged_path.plan = rebuilt_plan;
    let canonical = CanonicalProposalPayload {
        version: forged_path.version,
        created_at: forged_path.created_at,
        expires_at: forged_path.expires_at,
        source_tool: forged_path.source_tool.clone(),
        summary: forged_path.summary.clone(),
        deletion_mode: forged_path.deletion_mode,
        plan_sha256: forged_path.plan.plan_sha256.clone(),
        plan: forged_path.plan.clone(),
    };
    let hash_hex = blake3::hash(serde_json::to_vec(&canonical).expect("ser").as_slice())
        .to_hex()
        .to_string();
    forged_path.proposal_hash = hash_hex.clone();
    forged_path.uri = format!("{PROPOSAL_URI_PREFIX}{hash_hex}");
    let res_forged_path = verify_signed_cleanup_proposal(
        &paths,
        &guard,
        &forged_path,
        Some(&forged_path.uri),
        &cancel,
    )
    .expect("verify forged path");
    assert_eq!(
        res_forged_path.status,
        ProposalVerifyStatus::SignatureMismatch
    );
    assert!(!res_forged_path.mac_verified);
    assert!(!res_forged_path.can_apply);

    // 3. Altered DeletionMode -> HashMismatch
    for bad_mode in [DeletionMode::Permanent, DeletionMode::Shred] {
        let mut altered_mode = signed.clone();
        altered_mode.deletion_mode = bad_mode;
        let res_mode = verify_signed_cleanup_proposal(&paths, &guard, &altered_mode, None, &cancel)
            .expect("verify altered deletion mode");
        assert_eq!(res_mode.status, ProposalVerifyStatus::HashMismatch);
        assert!(!res_mode.can_apply);
    }

    // 4. Exact expiry boundary (`now == expires_at`) fails closed
    let res_exact_exp = verify_signed_cleanup_proposal_at(
        &paths,
        &guard,
        &signed,
        Some(&signed.uri),
        signed.expires_at,
        &cancel,
    )
    .expect("verify exact expiry");
    assert_eq!(res_exact_exp.status, ProposalVerifyStatus::Expired);
    assert!(res_exact_exp.expired);
    assert!(!res_exact_exp.can_apply);

    let res_past_exp = verify_signed_cleanup_proposal_at(
        &paths,
        &guard,
        &signed,
        Some(&signed.uri),
        signed.expires_at + Duration::milliseconds(1),
        &cancel,
    )
    .expect("verify past expiry");
    assert_eq!(res_past_exp.status, ProposalVerifyStatus::Expired);
    assert!(!res_past_exp.can_apply);

    // 5. Missing proposal.key fails closed on signed proposal (`SignatureMismatch`)
    let key_path = paths.data_dir.join(PROPOSAL_KEY_FILENAME);
    fs::remove_file(&key_path).expect("remove proposal.key");
    let res_missing_key =
        verify_signed_cleanup_proposal(&paths, &guard, &signed, Some(&signed.uri), &cancel)
            .expect("verify without key");
    assert_eq!(
        res_missing_key.status,
        ProposalVerifyStatus::SignatureMismatch
    );
    assert!(!res_missing_key.mac_verified);
    assert!(!res_missing_key.can_apply);

    // 6. Corrupted proposal.key (wrong byte length) errors closed
    fs::write(&key_path, b"too-short").expect("write short key");
    assert!(verify_signed_cleanup_proposal(&paths, &guard, &signed, None, &cancel).is_err());

    // 7. Downgrade attempt to unsigned_no_device_key while key is absent cannot apply
    fs::remove_file(&key_path).expect("remove short key");
    let mut downgraded = signed.clone();
    downgraded.signature_kind = SIGNATURE_KIND_UNSIGNED_NO_KEY.to_string();
    downgraded.signature_mac_hex.clear();
    let res_downgrade =
        verify_signed_cleanup_proposal(&paths, &guard, &downgraded, Some(&downgraded.uri), &cancel)
            .expect("verify downgraded");
    assert_eq!(
        res_downgrade.status,
        ProposalVerifyStatus::UnsignedNoDeviceKey
    );
    assert!(!res_downgrade.mac_verified);
    assert!(!res_downgrade.can_apply);
}

#[tokio::test]
async fn telemetry_db_ms_roundtrip_verify_and_apply_fail_closed_when_key_missing_or_tampered() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_paths(tmp.path());
    ensure_proposal_device_key(&paths).expect("create proposal.key");

    let target = paths.cache_dir.join("ms_roundtrip.bin");
    fs::write(&target, b"roundtrip-bytes").expect("write target");
    let plan: CleanupPlan = build_cleanup_plan(
        ScanProfile::Quick,
        DeletionMode::Trash,
        vec![make_item(target.clone(), 15)],
    )
    .expect("build plan");
    let proposal = build_signed_cleanup_proposal(
        &paths,
        plan,
        DeletionMode::Trash,
        "broomie_core",
        "Roundtrip test",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build proposal");
    assert_eq!(proposal.signature_kind, SIGNATURE_KIND_BLAKE3_KEYED_DEVICE);

    {
        let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
        let rec = proposal_to_storage_record(&proposal, "pending").expect("to record");
        db.upsert_signed_cleanup_proposal(&rec).expect("upsert");
        let loaded = db
            .get_signed_cleanup_proposal(&proposal.proposal_hash)
            .expect("get")
            .expect("present");
        let reconstructed = proposal_from_storage_record(&loaded).expect("reconstruct");
        assert_eq!(reconstructed.created_at, proposal.created_at);
        assert_eq!(reconstructed.expires_at, proposal.expires_at);
    }

    // Remove device key before applying via RealCoreBackend::with_context (which doesn't re-create key)
    let key_path = paths.data_dir.join(PROPOSAL_KEY_FILENAME);
    fs::remove_file(&key_path).expect("remove proposal.key");

    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("reopen db");
    let backend = RealCoreBackend::with_context(
        broomie_platform::PlatformProfile::detect(),
        paths.clone(),
        broomie_core::BroomieConfig::default(),
        Some(db),
    )
    .expect("construct backend");

    let (tx, _rx) = mpsc::channel(8);
    let err = backend
        .execute(
            CoreCommand::ApplySignedCleanupProposal {
                proposal_hash: proposal.proposal_hash.clone(),
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("missing proposal.key must block apply");
    assert!(err.to_string().contains("SignatureMismatch"));
    assert!(target.exists(), "target file must remain untouched");

    // Also test VerifySignedCleanupProposal via URI from telemetry.db after restoring key
    drop(backend);
    let _rw_backend = RealCoreBackend::new_with_paths(paths.clone()).expect("rw backend");
    let (tx, mut rx) = mpsc::channel(8);
    // Note: RealCoreBackend::new_with_paths created a NEW key, so old MAC must now fail closed!
    _rw_backend
        .execute(
            CoreCommand::VerifySignedCleanupProposal {
                uri_or_hash: proposal.uri.clone(),
                raw_json: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("verify with rotated key");
    match rx.recv().await {
        Some(CoreEvent::SignedCleanupProposalVerified(insp)) => {
            assert_eq!(insp.status, ProposalVerifyStatus::SignatureMismatch);
            assert!(!insp.can_apply);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}
