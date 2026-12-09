#![allow(clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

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
fn envelope_sign_list_verify_dry_run_revoke_cli_and_lc_all_c() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    // 1. `broomie envelope list --json` initially shows default Propose & Notify mode.
    let list_empty = broomie_cmd(&home)
        .args(["envelope", "list", "--json"])
        .output()
        .expect("run envelope list");
    assert!(
        list_empty.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_empty.stderr)
    );
    let empty_json: Value = serde_json::from_slice(&list_empty.stdout).expect("list json");
    assert_eq!(empty_json["default_mode"], "propose_and_notify");
    assert_eq!(empty_json["active_autonomous_enabled"], false);
    assert_eq!(empty_json["envelopes"].as_array().map(Vec::len), Some(0));

    // 2. `broomie envelope sign --id daily-safe --categories system,dev_global --max-gb-per-day 2 --expires-days 14 --require-snapshot --json`
    let sign_out = broomie_cmd(&home)
        .args([
            "envelope",
            "sign",
            "--id",
            "daily-safe",
            "--categories",
            "system,dev_global",
            "--max-gb-per-day",
            "2",
            "--expires-days",
            "14",
            "--require-snapshot",
            "--json",
        ])
        .output()
        .expect("run envelope sign");
    assert!(
        sign_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let signed_json: Value = serde_json::from_slice(&sign_out.stdout).expect("signed json");
    assert_eq!(signed_json["payload"]["envelope_id"], "daily-safe");
    assert_eq!(signed_json["payload"]["risk_ceiling"], "Safe");
    assert_eq!(signed_json["payload"]["require_snapshot"], true);
    assert_eq!(signed_json["payload"]["reversible_only"], true);
    assert_eq!(
        signed_json["payload"]["max_bytes_per_day"],
        2 * 1024_u64 * 1024 * 1024
    );

    let envelope_path = home.join(".config/broomie/envelopes/daily-safe.json");
    assert!(envelope_path.exists());

    // 3. `broomie envelope verify <path> --json` succeeds with active status.
    let verify_ok = broomie_cmd(&home)
        .args([
            "envelope",
            "verify",
            envelope_path.to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("run envelope verify");
    assert!(
        verify_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&verify_ok.stdout).expect("verify json");
    assert_eq!(verify_json["status"], "active");
    assert_eq!(verify_json["signature_valid"], true);

    // 4. `broomie envelope dry-run daily-safe --json` runs read-only evaluation.
    let dry_out = broomie_cmd(&home)
        .args(["envelope", "dry-run", "daily-safe", "--json"])
        .output()
        .expect("run envelope dry-run");
    assert!(
        dry_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).expect("dry-run json");
    assert_eq!(dry_json["envelope_id"], "daily-safe");
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["all_invariants_passed"], true);
    assert_eq!(dry_json["applied_count"], 0);

    // 5. `broomie envelope list` under `LC_ALL=C` renders cleanly.
    let list_lc_c = broomie_cmd(&home)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(["envelope", "list"])
        .output()
        .expect("run envelope list LC_ALL=C");
    assert!(list_lc_c.status.success());
    let list_text = String::from_utf8_lossy(&list_lc_c.stdout);
    assert!(list_text.contains("daily-safe"), "{list_text}");

    // 6. `broomie envelope revoke daily-safe --json` revokes it, and subsequent `verify` exits non-zero.
    let revoke_out = broomie_cmd(&home)
        .args(["envelope", "revoke", "daily-safe", "--json"])
        .output()
        .expect("run envelope revoke");
    assert!(revoke_out.status.success());
    let revoke_json: Value = serde_json::from_slice(&revoke_out.stdout).expect("revoke json");
    assert_eq!(revoke_json["revoked"], true);
    assert_eq!(revoke_json["envelope_id"], "daily-safe");

    let verify_revoked = broomie_cmd(&home)
        .args([
            "envelope",
            "verify",
            envelope_path.to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("run envelope verify after revoke");
    assert!(
        !verify_revoked.status.success(),
        "revoked envelope must exit non-zero on verify"
    );
    let verify_revoked_json: Value =
        serde_json::from_slice(&verify_revoked.stdout).expect("verify revoked json");
    assert_eq!(verify_revoked_json["status"], "revoked");
}

#[test]
fn mcp_streamable_http_refuses_startup_when_bearer_token_env_is_unset() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    let out = broomie_cmd(&home)
        .env_remove("BROOMIE_TEST_UNSET_TOKEN")
        .args([
            "mcp",
            "--transport",
            "streamable-http",
            "--bind",
            "127.0.0.1:0",
            "--bearer-token-env",
            "BROOMIE_TEST_UNSET_TOKEN",
        ])
        .output()
        .expect("run broomie mcp streamable-http without token");
    assert!(
        !out.status.success(),
        "streamable-http must refuse startup when bearer token env is unset"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("BROOMIE_TEST_UNSET_TOKEN") || stderr.contains("refuses startup"),
        "{stderr}"
    );
}

#[test]
fn cli_lang_accepts_all_seven_languages() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    for code in ["en", "vi", "ja", "zh-CN", "de", "fr", "es"] {
        let out = broomie_cmd(&home)
            .args(["--lang", code, "--json", "envelope", "list"])
            .output()
            .unwrap_or_else(|e| panic!("run --lang {code}: {e}"));
        assert!(
            out.status.success(),
            "--lang {code} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
