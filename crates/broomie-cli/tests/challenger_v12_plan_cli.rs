#![allow(clippy::expect_used)]

use std::path::Path;
use std::process::Command;

use broomie_core::platform::StandardPaths;
use broomie_core::storage::StorageDb;
use broomie_core::{
    DeletionMode, PROPOSAL_DEFAULT_TTL_SECS, ScanProfile, build_cleanup_plan,
    build_signed_cleanup_proposal, clean_item_from_hygiene_path, ensure_proposal_device_key,
    proposal_to_storage_record,
};
use serde_json::Value;

fn broomie_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    cmd.env("BROOMIE_HOME", home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("BROOMIE_NO_DAEMON", "1")
        .env("BROOMIE_NO_UPDATE_CHECK", "1");
    cmd
}

#[test]
fn cli_plan_verify_and_live_apply_roundtrip_and_tamper_rejection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let target = home.join(".cache/thumbnails/chal_target.png");
    std::fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
    std::fs::write(&target, b"challenger-cache-payload").expect("write target");

    let paths = StandardPaths::for_home(home.clone());
    ensure_proposal_device_key(&paths).expect("create proposal.key");

    let mut item = clean_item_from_hygiene_path(&target, false);
    item.selected_by_default = true;
    item.size_bytes = 24;
    let plan = build_cleanup_plan(ScanProfile::Quick, DeletionMode::DryRun, vec![item])
        .expect("build plan");
    let proposal = build_signed_cleanup_proposal(
        &paths,
        plan,
        DeletionMode::DryRun,
        "broomie_core",
        "CLI roundtrip test",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build proposal");

    {
        let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
        let rec = proposal_to_storage_record(&proposal, "pending").expect("to record");
        db.upsert_signed_cleanup_proposal(&rec).expect("upsert");
    }

    // 1. `broomie plan verify <URI> --json` succeeds and reports verified
    let verify_out = broomie_cmd(&home)
        .args(["plan", "verify", &proposal.uri, "--json"])
        .output()
        .expect("run plan verify");
    assert!(
        verify_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout).expect("json");
    assert_eq!(verify_json["status"], "verified");
    assert_eq!(verify_json["mac_verified"], true);
    assert_eq!(verify_json["can_apply"], true);

    // 2. Altered deletion_mode JSON fails verify & fails apply
    let mut bad_mode = proposal.clone();
    bad_mode.deletion_mode = DeletionMode::Permanent;
    let bad_mode_file = tmp.path().join("bad_mode.json");
    std::fs::write(
        &bad_mode_file,
        serde_json::to_vec_pretty(&bad_mode).expect("ser"),
    )
    .expect("write bad mode");

    let bad_mode_apply = broomie_cmd(&home)
        .args(["plan", "apply", bad_mode_file.to_str().expect("utf8"), "-y"])
        .output()
        .expect("apply bad mode");
    assert!(!bad_mode_apply.status.success());
    assert!(target.exists());

    // 3. Altered target path JSON fails apply
    let mut bad_path = proposal.clone();
    bad_path.plan.items[0].path = home.join(".cache/thumbnails/other.png");
    let bad_path_file = tmp.path().join("bad_path.json");
    std::fs::write(
        &bad_path_file,
        serde_json::to_vec_pretty(&bad_path).expect("ser"),
    )
    .expect("write bad path");

    let bad_path_apply = broomie_cmd(&home)
        .args(["plan", "apply", bad_path_file.to_str().expect("utf8"), "-y"])
        .output()
        .expect("apply bad path");
    assert!(!bad_path_apply.status.success());
    assert!(target.exists());

    // 4. Expired validly-signed proposal JSON fails apply (even with --dry-run)
    let mut item_exp = clean_item_from_hygiene_path(&target, false);
    item_exp.selected_by_default = true;
    item_exp.size_bytes = 24;
    let plan_exp = build_cleanup_plan(ScanProfile::Quick, DeletionMode::DryRun, vec![item_exp])
        .expect("build exp plan");
    let expired = build_signed_cleanup_proposal(
        &paths,
        plan_exp,
        DeletionMode::DryRun,
        "broomie_core",
        "CLI expiry test",
        1,
    )
    .expect("build 1s ttl proposal");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let expired_file = tmp.path().join("expired.json");
    std::fs::write(
        &expired_file,
        serde_json::to_vec_pretty(&expired).expect("ser"),
    )
    .expect("write expired");

    let expired_apply = broomie_cmd(&home)
        .args([
            "plan",
            "apply",
            expired_file.to_str().expect("utf8"),
            "--dry-run",
            "-y",
        ])
        .output()
        .expect("apply expired");
    assert!(!expired_apply.status.success());

    // 5. Unsigned proposal JSON (`unsigned_no_device_key`) is rejected by live `broomie plan apply`
    let mut unsigned = proposal.clone();
    unsigned.signature_kind = "unsigned_no_device_key".to_string();
    unsigned.signature_mac_hex.clear();
    let unsigned_file = tmp.path().join("unsigned.json");
    std::fs::write(
        &unsigned_file,
        serde_json::to_vec_pretty(&unsigned).expect("ser"),
    )
    .expect("write unsigned");

    let unsigned_apply = broomie_cmd(&home)
        .args(["plan", "apply", unsigned_file.to_str().expect("utf8"), "-y"])
        .output()
        .expect("apply unsigned");
    assert!(!unsigned_apply.status.success());

    // 6. Live `broomie plan apply <URI> -y --json` succeeds and updates status in telemetry.db
    let apply_out = broomie_cmd(&home)
        .args(["plan", "apply", &proposal.uri, "-y", "--json"])
        .output()
        .expect("run live plan apply");
    assert!(
        apply_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_json: Value = serde_json::from_slice(&apply_out.stdout).expect("apply json");
    assert_eq!(apply_json["mode"], "DryRun");

    let db = StorageDb::open_read_only(&paths.broomie_telemetry_db())
        .expect("open ro")
        .expect("db exists");
    let rec = db
        .get_signed_cleanup_proposal(&proposal.proposal_hash)
        .expect("get")
        .expect("exists");
    assert_eq!(rec.status, "applied");
    assert!(rec.acted_at.is_some());
}
