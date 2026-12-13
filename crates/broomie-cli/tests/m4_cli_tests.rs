#![allow(clippy::expect_used)]

use std::path::Path;
use std::process::Command;

use serde_json::Value;

mod isolated_scan_env;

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
        .env("BROOMIE_NO_UPDATE_CHECK", "1")
        .env_remove("BROOMIE_LANG");
    isolated_scan_env::isolate_scan_roots(&mut cmd, home);
    cmd
}

fn pack_raw_zstd_frame(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 255);
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]); // Zstd magic
    frame.push(0x20); // Single_Segment_Flag=1, 1-byte FCS
    frame.push(payload.len() as u8);
    let hdr = ((payload.len() as u32) << 3) | 1; // last=1, type=0 (raw)
    frame.extend_from_slice(&hdr.to_le_bytes()[..3]);
    frame.extend_from_slice(payload);
    frame
}

fn build_minimal_ncdu_ex1_cbor() -> Vec<u8> {
    // Minimal ncdu 2.6+ CBOR tree: file `demo.bin` (asize=2048, dsize=4096) inside root `/demo`.
    let mut cbor = Vec::new();
    // File item at offset 0: map(4) {0:1, 1:"demo.bin", 3:2048, 4:4096}
    cbor.push(0xA4);
    cbor.extend_from_slice(&[0x00, 0x01]); // type = file
    cbor.extend_from_slice(&[0x01, 0x68]); // name = text(8)
    cbor.extend_from_slice(b"demo.bin");
    cbor.extend_from_slice(&[0x03, 0x19, 0x08, 0x00]); // asize = 2048
    cbor.extend_from_slice(&[0x04, 0x19, 0x10, 0x00]); // dsize = 4096

    let root_off = cbor.len() as u64;
    // Root dir item: map(3) {0:0, 1:b"/demo", 12:0}
    cbor.push(0xA3);
    cbor.extend_from_slice(&[0x00, 0x00]); // type = dir
    cbor.extend_from_slice(&[0x01, 0x45]); // name = bytes(5)
    cbor.extend_from_slice(b"/demo");
    cbor.extend_from_slice(&[0x0C, 0x00]); // sub = block 0 offset 0

    let comp = pack_raw_zstd_frame(&cbor);
    let mut out = Vec::from(*b"\xbfncduEX1");
    let data_off = out.len() as u64;
    let data_total_len = (comp.len() + 8) as u32;
    let data_type_len = data_total_len; // type 0
    out.extend_from_slice(&data_type_len.to_be_bytes());
    out.extend_from_slice(&comp);
    out.extend_from_slice(&data_type_len.to_be_bytes());

    let mut idx_payload = Vec::new();
    let ptr = (data_off << 24) | u64::from(data_total_len);
    idx_payload.extend_from_slice(&ptr.to_be_bytes());
    idx_payload.extend_from_slice(&root_off.to_be_bytes());
    let idx_total_len = (idx_payload.len() + 8) as u32;
    let idx_type_len = (1u32 << 28) | idx_total_len;
    out.extend_from_slice(&idx_type_len.to_be_bytes());
    out.extend_from_slice(&idx_payload);
    out.extend_from_slice(&idx_type_len.to_be_bytes());
    out
}

#[test]
fn m4_cli_binary_track_c_and_d_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");

    // 1. `broomie --json forecast --lookback-days 7`
    let fc = broomie_cmd(&home)
        .args(["--json", "forecast", "--lookback-days", "7"])
        .output()
        .expect("run forecast");
    assert!(
        fc.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&fc.stderr)
    );
    let fc_json: Value = serde_json::from_slice(&fc.stdout).expect("forecast json");
    assert!(fc_json["volumes"].is_array());

    // 2. `broomie --json pools status`
    let pools = broomie_cmd(&home)
        .args(["--json", "pools", "status"])
        .output()
        .expect("run pools status");
    assert!(
        pools.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pools.stderr)
    );
    let pools_json: Value = serde_json::from_slice(&pools.stdout).expect("pools json");
    assert!(pools_json["pools"].is_array());

    // 3. `broomie policy validate` (valid = 0, invalid = 3) & `policy diff`
    let valid_policy = tmp.path().join("policy.toml");
    std::fs::write(
        &valid_policy,
        "version = 1\nrisk_ceiling = \"Safe\"\nmin_age_days = 21\n",
    )
    .expect("write policy");
    let pv_ok = broomie_cmd(&home)
        .args([
            "--json",
            "policy",
            "validate",
            valid_policy.to_str().expect("utf8"),
        ])
        .output()
        .expect("run policy validate");
    assert!(pv_ok.status.success());
    let pv_ok_json: Value = serde_json::from_slice(&pv_ok.stdout).expect("pv json");
    assert_eq!(pv_ok_json["valid"], true);

    let invalid_policy = tmp.path().join("bad.toml");
    std::fs::write(
        &invalid_policy,
        "version = 1\nwebhook_url = \"https://bad\"\n",
    )
    .expect("write bad policy");
    let pv_bad = broomie_cmd(&home)
        .args([
            "--json",
            "policy",
            "validate",
            invalid_policy.to_str().expect("utf8"),
        ])
        .output()
        .expect("run bad policy validate");
    assert_eq!(pv_bad.status.code(), Some(3));
    let err_env: Value = serde_json::from_slice(&pv_bad.stderr).expect("err envelope");
    assert_eq!(err_env["exit_code"], 3);
    assert_eq!(err_env["code"], "policy_invalid");

    let pd = broomie_cmd(&home)
        .args([
            "--json",
            "policy",
            "diff",
            valid_policy.to_str().expect("utf8"),
        ])
        .output()
        .expect("run policy diff");
    assert!(
        pd.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pd.stderr)
    );
    let pd_json: Value = serde_json::from_slice(&pd.stdout).expect("pd json");
    assert_eq!(pd_json["has_changes"], true);

    // 4. Test summary routing, not live CI cache inventory; scan only the empty fixture's
    // browser category. Use the human invocation to test LC_ALL=C without a second forecast scan.
    let summary_file = tmp.path().join("step_summary.md");
    let ci_with_env = broomie_cmd(&home)
        .env("GITHUB_STEP_SUMMARY", &summary_file)
        .args([
            "ci-clean",
            "--target-free-gb",
            "1",
            "--dry-run",
            "--github-summary",
            "--category",
            "browser",
        ])
        .output()
        .expect("run ci-clean with summary env");
    assert!(
        ci_with_env.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ci_with_env.stderr)
    );
    let summary_md = std::fs::read_to_string(&summary_file).expect("read GITHUB_STEP_SUMMARY");
    assert!(summary_md.contains("### Broomie CI Runner Reclaim Summary"));

    let ci_no_env = broomie_cmd(&home)
        .env_remove("GITHUB_STEP_SUMMARY")
        .env("LC_ALL", "C")
        .env("LANG", "vi_VN.UTF-8")
        .args([
            "ci-clean",
            "--target-free-gb",
            "1",
            "--dry-run",
            "--github-summary",
            "--category",
            "browser",
        ])
        .output()
        .expect("run ci-clean without summary env");
    assert!(
        ci_no_env.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ci_no_env.stderr)
    );
    let ci_stdout = String::from_utf8(ci_no_env.stdout).expect("utf8");
    assert!(ci_stdout.contains("### Broomie CI Runner Reclaim Summary"));
    assert!(ci_stdout.starts_with("CI Runner Reclaim"), "{ci_stdout}");

    // 5. `broomie --json fleet status --inventory <empty_fleet.toml>`
    let fleet_inv = tmp.path().join("fleet.toml");
    std::fs::write(&fleet_inv, "hosts = []\n").expect("write fleet.toml");
    let fleet = broomie_cmd(&home)
        .args([
            "--json",
            "fleet",
            "status",
            "--inventory",
            fleet_inv.to_str().expect("utf8"),
        ])
        .output()
        .expect("run fleet status");
    assert!(
        fleet.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&fleet.stderr)
    );
    let fleet_json: Value = serde_json::from_slice(&fleet.stdout).expect("fleet json");
    assert_eq!(fleet_json["total_hosts"], 0);

    // 6. `broomie --json dev nix-pins`
    let nix_pins = broomie_cmd(&home)
        .args(["--json", "dev", "nix-pins"])
        .output()
        .expect("run dev nix-pins");
    assert!(
        nix_pins.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&nix_pins.stderr)
    );
    let nix_json: Value = serde_json::from_slice(&nix_pins.stdout).expect("nix json");
    assert!(nix_json["pins"].is_array());

    // 7. `broomie analyze --import-ncdu2 <ncduEX1.ncdu> --flat --json`
    let ncdu_path = tmp.path().join("export26.ncdu");
    std::fs::write(&ncdu_path, build_minimal_ncdu_ex1_cbor()).expect("write ncduEX1");
    let az = broomie_cmd(&home)
        .args([
            "--json",
            "analyze",
            "--import-ncdu2",
            ncdu_path.to_str().expect("utf8"),
            "--flat",
        ])
        .output()
        .expect("run analyze --import-ncdu2");
    assert!(
        az.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&az.stderr)
    );
    let az_json: Value = serde_json::from_slice(&az.stdout).expect("analyze ncduEX1 json");
    assert_eq!(az_json["root"], "/demo");
    assert_eq!(az_json["flat_files"][0]["name"], "demo.bin");
    assert_eq!(az_json["flat_files"][0]["size_bytes"], 4096);
}
