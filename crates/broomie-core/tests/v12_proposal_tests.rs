#![allow(clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::{
    CleanupPlan, CoreBackend, DeletionMode, PROPOSAL_DEFAULT_TTL_SECS, PROPOSAL_KEY_FILENAME,
    PROPOSAL_URI_PREFIX, ProposalVerifyStatus, RealCoreBackend, SIGNATURE_KIND_BLAKE3_KEYED_DEVICE,
    SIGNATURE_KIND_UNSIGNED_NO_KEY, SafetyGuard, ScanProfile, build_cleanup_plan,
    build_signed_cleanup_proposal, constant_time_eq_bytes, ensure_proposal_device_key,
    load_proposal_device_key, proposal_from_storage_record, proposal_to_storage_record,
    verify_signed_cleanup_proposal, verify_signed_cleanup_proposal_at,
};
use broomie_platform::{PrivilegeLevel, StandardPaths};
use broomie_storage::StorageDb;
use chrono::Duration;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn make_test_paths(root: &std::path::Path) -> StandardPaths {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("create home");
    let paths = StandardPaths::for_home(home);
    fs::create_dir_all(&paths.cache_dir).expect("create cache");
    paths
}

fn make_sample_plan(paths: &StandardPaths) -> CleanupPlan {
    let target = paths.cache_dir.join("sample-cache.bin");
    fs::write(&target, b"cached-payload-bytes").expect("write target");
    let item = CleanItem {
        id: "test.cache.sample".to_string(),
        cleaner_id: "test_cleaner".to_string(),
        category: CleanerCategory::System,
        label: "Sample cache file".to_string(),
        path: target,
        allowed_root: None,
        size_bytes: 20,
        file_count: 1,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some("Safe test cache".to_string()),
    };
    build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, vec![item])
        .expect("build cleanup plan")
}

#[test]
fn constant_time_eq_bytes_verifies_exact_equality_and_rejects_mismatches() {
    assert!(constant_time_eq_bytes(b"abcdef0123", b"abcdef0123"));
    assert!(!constant_time_eq_bytes(b"abcdef0123", b"xbcdef0123"));
    assert!(!constant_time_eq_bytes(b"abcdef0123", b"abcdef0124"));
    assert!(!constant_time_eq_bytes(b"abcdef", b"abcdef0"));
}

#[test]
fn proposal_key_created_only_on_writable_startup_and_never_in_read_only_mode() {
    let tmp = TempDir::new().expect("tempdir");
    let paths_ro = make_test_paths(&tmp.path().join("ro"));

    let ro_backend = RealCoreBackend::new_read_only_with_paths(paths_ro.clone())
        .expect("init read-only backend");
    assert!(ro_backend.is_read_only());
    assert!(
        !paths_ro.data_dir.join(PROPOSAL_KEY_FILENAME).exists(),
        "read-only startup must never create proposal.key"
    );
    assert!(
        !paths_ro.broomie_telemetry_db().exists(),
        "read-only startup must never create telemetry.db"
    );
    assert!(
        load_proposal_device_key(&paths_ro)
            .expect("load missing key")
            .is_none()
    );

    let paths_rw = make_test_paths(&tmp.path().join("rw"));
    let _rw_backend =
        RealCoreBackend::new_with_paths(paths_rw.clone()).expect("init writable backend");
    let key_path = paths_rw.data_dir.join(PROPOSAL_KEY_FILENAME);
    assert!(
        key_path.exists(),
        "writable startup must create proposal.key"
    );
    let key_bytes = fs::read(&key_path).expect("read proposal.key");
    assert_eq!(key_bytes.len(), 32);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&key_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "proposal.key must have 0o600 permissions");
    }
}

#[test]
fn signed_proposal_verifies_when_untampered_and_fails_closed_on_tampering_or_expiry() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_test_paths(tmp.path());
    ensure_proposal_device_key(&paths).expect("create device key");

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let plan = make_sample_plan(&paths);
    let proposal = build_signed_cleanup_proposal(
        &paths,
        plan,
        DeletionMode::Trash,
        "broomie_mcp",
        "Clean stale user cache",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build signed proposal");

    assert_eq!(proposal.signature_kind, SIGNATURE_KIND_BLAKE3_KEYED_DEVICE);
    assert_eq!(proposal.signature_mac_hex.len(), 64);
    assert!(proposal.uri.starts_with(PROPOSAL_URI_PREFIX));

    let cancel = CancellationToken::new();
    let ok =
        verify_signed_cleanup_proposal(&paths, &guard, &proposal, Some(&proposal.uri), &cancel)
            .expect("verify untampered proposal");
    assert_eq!(ok.status, ProposalVerifyStatus::Verified);
    assert!(ok.mac_verified);
    assert!(!ok.expired);
    assert!(ok.can_apply);

    // 1. Tamper with payload summary -> hash mismatch & fail closed
    let mut tampered_summary = proposal.clone();
    tampered_summary.summary = "Tampered destructive summary".to_string();
    let res_tampered =
        verify_signed_cleanup_proposal(&paths, &guard, &tampered_summary, None, &cancel)
            .expect("verify tampered summary");
    assert_eq!(res_tampered.status, ProposalVerifyStatus::HashMismatch);
    assert!(!res_tampered.mac_verified);
    assert!(!res_tampered.can_apply);

    // 2. Tamper with keyed MAC -> SignatureMismatch & fail closed
    let mut tampered_mac = proposal.clone();
    let mut chars: Vec<char> = tampered_mac.signature_mac_hex.chars().collect();
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    tampered_mac.signature_mac_hex = chars.into_iter().collect();
    let res_bad_mac = verify_signed_cleanup_proposal(&paths, &guard, &tampered_mac, None, &cancel)
        .expect("verify bad mac");
    assert_eq!(res_bad_mac.status, ProposalVerifyStatus::SignatureMismatch);
    assert!(!res_bad_mac.mac_verified);
    assert!(!res_bad_mac.can_apply);

    // 3. Caller URI hash mismatch -> HashMismatch
    let wrong_uri = format!("{PROPOSAL_URI_PREFIX}{}", "f".repeat(64));
    let res_wrong_uri =
        verify_signed_cleanup_proposal(&paths, &guard, &proposal, Some(&wrong_uri), &cancel)
            .expect("verify wrong uri");
    assert_eq!(res_wrong_uri.status, ProposalVerifyStatus::HashMismatch);
    assert!(!res_wrong_uri.can_apply);

    // 4. Expired proposal -> Expired & cannot apply
    let future_now = proposal.expires_at + Duration::seconds(1);
    let res_expired = verify_signed_cleanup_proposal_at(
        &paths,
        &guard,
        &proposal,
        Some(&proposal.uri),
        future_now,
        &cancel,
    )
    .expect("verify expired proposal");
    assert_eq!(res_expired.status, ProposalVerifyStatus::Expired);
    assert!(res_expired.expired);
    assert!(!res_expired.can_apply);
}

#[test]
fn unsigned_no_device_key_is_never_trusted_as_signed_and_forged_mac_fails_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_test_paths(tmp.path());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let plan = make_sample_plan(&paths);
    let cancel = CancellationToken::new();

    // Without proposal.key, read-only proposal produces unsigned_no_device_key and writes nothing.
    let proposal = build_signed_cleanup_proposal(
        &paths,
        plan,
        DeletionMode::Trash,
        "broomie_mcp",
        "Read-only cleanup proposal",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build unsigned proposal");
    assert_eq!(proposal.signature_kind, SIGNATURE_KIND_UNSIGNED_NO_KEY);
    assert!(proposal.signature_mac_hex.is_empty());
    assert!(proposal.signing_hint.is_some());
    assert!(!paths.data_dir.join(PROPOSAL_KEY_FILENAME).exists());

    let inspected =
        verify_signed_cleanup_proposal(&paths, &guard, &proposal, Some(&proposal.uri), &cancel)
            .expect("inspect unsigned proposal");
    assert_eq!(inspected.status, ProposalVerifyStatus::UnsignedNoDeviceKey);
    assert!(!inspected.mac_verified);
    assert!(!inspected.can_apply);
    assert!(
        inspected
            .warnings
            .iter()
            .any(|w| w.contains("unsigned_no_device_key"))
    );

    // Forged non-empty MAC when proposal.key is absent MUST fail closed as SignatureMismatch.
    let mut forged = proposal.clone();
    forged.signature_kind = SIGNATURE_KIND_BLAKE3_KEYED_DEVICE.to_string();
    forged.signature_mac_hex = "a".repeat(64);
    let forged_res = verify_signed_cleanup_proposal(&paths, &guard, &forged, None, &cancel)
        .expect("verify forged proposal");
    assert_eq!(forged_res.status, ProposalVerifyStatus::SignatureMismatch);
    assert!(!forged_res.mac_verified);
    assert!(!forged_res.can_apply);

    // Forged non-empty MAC even with `unsigned_no_device_key` tag MUST also fail closed.
    let mut mixed_forge = proposal;
    mixed_forge.signature_mac_hex = "b".repeat(64);
    let mixed_res = verify_signed_cleanup_proposal(&paths, &guard, &mixed_forge, None, &cancel)
        .expect("verify mixed forged proposal");
    assert_eq!(mixed_res.status, ProposalVerifyStatus::SignatureMismatch);
    assert!(!mixed_res.mac_verified);
    assert!(!mixed_res.can_apply);
}

#[test]
fn signed_proposal_blocks_protected_system_paths_during_verification() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_test_paths(tmp.path());
    ensure_proposal_device_key(&paths).expect("create device key");
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    let protected = if cfg!(windows) {
        PathBuf::from(r"C:\Windows\System32")
    } else {
        PathBuf::from("/etc")
    };
    let item = CleanItem {
        id: "unsafe.item".to_string(),
        cleaner_id: "test".to_string(),
        category: CleanerCategory::System,
        label: "Protected root".to_string(),
        path: protected,
        allowed_root: None,
        size_bytes: 100,
        file_count: 1,
        risk: RiskLevel::Caution,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let plan = build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, vec![item])
        .expect("build plan");
    let proposal = build_signed_cleanup_proposal(
        &paths,
        plan,
        DeletionMode::Trash,
        "test",
        "Bad proposal",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build proposal");

    let inspection =
        verify_signed_cleanup_proposal(&paths, &guard, &proposal, None, &CancellationToken::new())
            .expect("verify proposal");
    assert!(inspection.hard_blocked_count > 0);
    assert!(!inspection.can_apply);
}

#[test]
fn persisted_proposal_roundtrips_through_sqlite_without_submillisecond_hash_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_test_paths(tmp.path());
    ensure_proposal_device_key(&paths).expect("create device key");
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let plan = make_sample_plan(&paths);

    let proposal = build_signed_cleanup_proposal(
        &paths,
        plan,
        DeletionMode::Trash,
        "broomie_cli",
        "Persisted millisecond round-trip test",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build proposal");

    assert_eq!(proposal.created_at.timestamp_subsec_nanos() % 1_000_000, 0);
    assert_eq!(proposal.expires_at.timestamp_subsec_nanos() % 1_000_000, 0);

    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let rec = proposal_to_storage_record(&proposal, "pending").expect("to record");
    db.upsert_signed_cleanup_proposal(&rec)
        .expect("upsert proposal");

    let loaded_rec = db
        .get_signed_cleanup_proposal(&proposal.proposal_hash)
        .expect("query proposal")
        .expect("persisted proposal exists");
    let reconstructed = proposal_from_storage_record(&loaded_rec).expect("from record");

    let inspection = verify_signed_cleanup_proposal(
        &paths,
        &guard,
        &reconstructed,
        Some(&proposal.uri),
        &CancellationToken::new(),
    )
    .expect("verify persisted proposal");

    assert_eq!(inspection.status, ProposalVerifyStatus::Verified);
    assert!(inspection.mac_verified);
    assert!(inspection.can_apply);
    assert_eq!(inspection.proposal.proposal_hash, proposal.proposal_hash);
}
