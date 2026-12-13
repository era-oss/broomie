//! End-to-end tests for Milestone M3 Pure-Rust Self-Updating Trampoline & Fail-Closed Security:
//! 1. Bad/missing Minisign signature fail-closed before extraction/swap.
//! 2. Disallowed HTTP redirect host fail-closed enforcement.
//! 3. Mock staged binary swap + relaunch + clean post-update boot confirmation (`0o600` manifest).
//! 4. Simulated crash-on-boot triggering automatic `.old` rollback & `RolledBack` manifest state.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use broomie_core::platform::crypto_sign::{Ed25519Keypair, MinisignPublicKey};
use broomie_core::platform::http::{HttpClientError, SsrfPolicy, execute as execute_http};
use broomie_core::update_install::build_update_http_options;
use broomie_core::update_sig::sign_minisig_for_test;
use broomie_core::{
    ALLOWED_UPDATE_HOSTS, HandoffState, ReleaseAsset, SelfUpdateRequest, StageUpdateRequest,
    TrampolineOptions, UpdateChannel, UpdateCheckResult, UpdateInstallTarget, UpdateMethod,
    UpdatePackage, confirm_post_update_boot, handoff_manifest_path,
    parse_github_releases_json_for_channel, parse_sha256_checksum, plan_update_install,
    read_handoff_manifest, run_self_update_with_options, run_staged_update_trampoline_with_options,
    sha256_hex, stage_and_verify_update, verify_sha256sums_minisig,
};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

fn compile_mock_rust_binary(
    dir: &Path,
    name: &str,
    version: &str,
    exit_code_on_run: i32,
) -> PathBuf {
    let rs_path = dir.join(format!("{name}.rs"));
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let bin_path = dir.join(exe_name);
    let src = format!(
        r#"
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {{
        println!("broomie-mock {version}");
        return;
    }}
    let code: i32 = {exit_code_on_run};
    if code == 0 {{
        std::thread::sleep(std::time::Duration::from_millis(250));
    }} else {{
        std::process::exit(code);
    }}
}}
"#
    );
    std::fs::write(&rs_path, src).expect("write mock rs source");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let out = Command::new(&rustc)
        .arg("--edition")
        .arg("2021")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke rustc");
    assert!(
        out.status.success(),
        "rustc failed compiling mock binary: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

#[test]
fn update_channel_stable_vs_beta_release_discovery() {
    let raw_releases = r#"[
        {
            "tag_name": "v1.2.0-beta.2",
            "prerelease": true,
            "draft": false,
            "html_url": "https://github.com/era-oss/broomie/releases/tag/v1.2.0-beta.2",
            "assets": [
                {"name": "broomie-cli-x86_64-unknown-linux-gnu.tar.xz", "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.2.0-beta.2/broomie-cli-x86_64-unknown-linux-gnu.tar.xz"},
                {"name": "SHA256SUMS", "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.2.0-beta.2/SHA256SUMS"}
            ]
        },
        {
            "tag_name": "v1.1.0",
            "prerelease": false,
            "draft": false,
            "html_url": "https://github.com/era-oss/broomie/releases/tag/v1.1.0",
            "assets": [
                {"name": "broomie-cli-x86_64-unknown-linux-gnu.tar.xz", "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.1.0/broomie-cli-x86_64-unknown-linux-gnu.tar.xz"},
                {"name": "SHA256SUMS", "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.1.0/SHA256SUMS"}
            ]
        }
    ]"#;

    let stable = parse_github_releases_json_for_channel(
        raw_releases,
        "1.0.0",
        "x86_64-unknown-linux-gnu",
        UpdatePackage::Cli,
        UpdateChannel::Stable,
    )
    .expect("stable channel");
    assert_eq!(stable.latest_version, "1.1.0");

    let beta = parse_github_releases_json_for_channel(
        raw_releases,
        "1.1.0",
        "x86_64-unknown-linux-gnu",
        UpdatePackage::Cli,
        UpdateChannel::Beta,
    )
    .expect("beta channel");
    assert_eq!(beta.latest_version, "1.2.0-beta.2");
    assert!(beta.update_available);
}

#[test]
fn bad_or_missing_minisig_signature_fails_closed_before_swap() {
    let kp = Ed25519Keypair::from_seed_bytes([0x33; 32]);
    let wrong_kp = Ed25519Keypair::from_seed_bytes([0x77; 32]);
    let key_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04];
    let pubkey = MinisignPublicKey::from_parts(key_id, kp.public_key());
    let wrong_pubkey = MinisignPublicKey::from_parts(key_id, wrong_kp.public_key());

    let sums = b"1111111111111111111111111111111111111111111111111111111111111111  broomie-cli-x86_64-unknown-linux-gnu.tar.xz\n";
    let valid_sig = sign_minisig_for_test(
        &kp,
        key_id,
        sums,
        "test signature",
        "timestamp:1760000000\tfile:SHA256SUMS",
    );

    assert!(verify_sha256sums_minisig(sums, &valid_sig, Some(&pubkey)).is_ok());
    assert!(verify_sha256sums_minisig(sums, &valid_sig, Some(&wrong_pubkey)).is_err());

    // Tampered manifest rejected even with valid signature string.
    let tampered_sums = b"2222222222222222222222222222222222222222222222222222222222222222  broomie-cli-x86_64-unknown-linux-gnu.tar.xz\n";
    assert!(verify_sha256sums_minisig(tampered_sums, &valid_sig, Some(&pubkey)).is_err());

    // run_self_update_with_options MUST fail closed before pre_swap_hook when .minisig is missing.
    let tmp = tempdir().expect("tempdir");
    let target_exe = tmp.path().join("bin/broomie");
    std::fs::create_dir_all(target_exe.parent().expect("parent")).expect("mkdir");
    std::fs::write(&target_exe, b"existing-binary").expect("write target");

    let check = UpdateCheckResult {
        current_version: "1.0.0".to_string(),
        latest_version: "1.1.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v1.1.0".to_string(),
        asset_name: Some("broomie-cli-x86_64-unknown-linux-gnu.tar.xz".to_string()),
        asset_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v1.1.0/broomie-cli-x86_64-unknown-linux-gnu.tar.xz"
                .to_string(),
        ),
        sha256_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v1.1.0/SHA256SUMS".to_string(),
        ),
        ..Default::default()
    };
    let target = UpdateInstallTarget::StandaloneBinary {
        exe: target_exe.clone(),
    };
    let mut pre_swap_called = false;
    let err = run_self_update_with_options(
        &SelfUpdateRequest {
            info: &check,
            target: &target,
            package: UpdatePackage::Cli,
            target_triple: "x86_64-unknown-linux-gnu",
            staging_root: &tmp.path().join("staging"),
        },
        &mut |_| {},
        &CancellationToken::new(),
        Some(&pubkey),
        || {
            pre_swap_called = true;
            Ok(())
        },
    )
    .expect_err("missing SHA256SUMS.minisig must fail closed");
    assert!(err.to_string().contains("SHA256SUMS.minisig"));
    assert!(!pre_swap_called);
    assert_eq!(
        std::fs::read(&target_exe).expect("read"),
        b"existing-binary"
    );

    // Release layout with unsigned per-asset `.dmg.sha256` + signed `sha256.sum` + `sha256.sum.minisig`:
    // `plan_update_install` must select the signed `sha256.sum` + `sha256.sum.minisig` pair so
    // macOS `.app` DMG verification succeeds rather than verifying `sha256.sum.minisig` against `.dmg.sha256`.
    let dmg_name = "broomie-gui-v1.2.3-aarch64-apple-darwin.dmg";
    let dmg_bytes = b"UDZO_FAKE_DMG_PAYLOAD";
    let dmg_sha = sha256_hex(dmg_bytes);
    let release_sums = format!(
        "{dmg_sha}  {dmg_name}\n1111111111111111111111111111111111111111111111111111111111111111  broomie-cli-aarch64-apple-darwin.tar.xz\n"
    );
    let release_sig = sign_minisig_for_test(
        &kp,
        key_id,
        release_sums.as_bytes(),
        "broomie v1.2.3",
        "timestamp:1760000001\tfile:sha256.sum",
    );
    let dmg_check = UpdateCheckResult {
        current_version: "1.2.1".to_string(),
        latest_version: "1.2.3".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v1.2.3".to_string(),
        assets: vec![
            ReleaseAsset {
                name: dmg_name.to_string(),
                url: format!(
                    "https://github.com/era-oss/broomie/releases/download/v1.2.3/{dmg_name}"
                ),
                size: Some(dmg_bytes.len() as u64),
            },
            ReleaseAsset {
                name: format!("{dmg_name}.sha256"),
                url: format!(
                    "https://github.com/era-oss/broomie/releases/download/v1.2.3/{dmg_name}.sha256"
                ),
                size: None,
            },
            ReleaseAsset {
                name: "sha256.sum".to_string(),
                url: "https://github.com/era-oss/broomie/releases/download/v1.2.3/sha256.sum"
                    .to_string(),
                size: None,
            },
            ReleaseAsset {
                name: "sha256.sum.minisig".to_string(),
                url:
                    "https://github.com/era-oss/broomie/releases/download/v1.2.3/sha256.sum.minisig"
                        .to_string(),
                size: None,
            },
        ],
        ..Default::default()
    };
    let mac_target = UpdateInstallTarget::MacAppBundle {
        bundle: PathBuf::from("/Applications/Broomie.app"),
        exe_name: "broomie-gui".to_string(),
    };
    let plan = plan_update_install(
        &dmg_check,
        &mac_target,
        "aarch64-apple-darwin",
        UpdatePackage::Gui,
    )
    .expect("plan mac dmg");
    assert_eq!(plan.asset_name, dmg_name);
    assert!(plan.sha256_url.ends_with("/sha256.sum"));
    assert_eq!(
        plan.minisig_url.as_deref(),
        Some("https://github.com/era-oss/broomie/releases/download/v1.2.3/sha256.sum.minisig")
    );
    verify_sha256sums_minisig(release_sums.as_bytes(), &release_sig, Some(&pubkey))
        .expect("signed sha256.sum verifies");
    assert_eq!(
        parse_sha256_checksum(&release_sums, &plan.asset_name).as_deref(),
        Some(dmg_sha.as_str())
    );
}

#[test]
fn disallowed_redirect_host_fails_closed() {
    let opts = build_update_http_options(
        "https://github.com/era-oss/broomie/releases/download/v1/SHA256SUMS",
        65_536,
        "broomie-test",
    )
    .expect("update http opts");
    assert!(opts.https_only);
    let redirect_allow = opts
        .allowed_redirect_hosts
        .expect("allowed_redirect_hosts must be enforced");
    assert_eq!(redirect_allow.len(), ALLOWED_UPDATE_HOSTS.len());
    assert!(
        redirect_allow
            .iter()
            .any(|h| h == "objects.githubusercontent.com")
    );

    // Spin up a local 302 redirect server targeting an untrusted host and verify HTTP layer
    // fails closed with RedirectHostNotAllowed / HttpsRequired / SsrfBlocked.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            drop(stream.read(&mut buf));
            drop(stream.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: https://evil-mirror.example/broomie.tar.xz\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ));
        }
    });

    let mut local_opts =
        broomie_platform::http::HttpRequestOptions::get(format!("http://{addr}/release.tar.xz"));
    local_opts.https_only = false;
    local_opts.ssrf_policy = SsrfPolicy::allow_local_and_private_lan();
    local_opts.max_redirects = 3;
    local_opts.allowed_redirect_hosts = Some(
        ALLOWED_UPDATE_HOSTS
            .iter()
            .map(|h| (*h).to_string())
            .collect(),
    );
    local_opts.timeout = Duration::from_secs(3);

    let err = execute_http(&local_opts, &CancellationToken::new())
        .expect_err("redirect to untrusted host must be blocked fail-closed");
    assert!(
        matches!(
            err,
            HttpClientError::RedirectHostNotAllowed { .. } | HttpClientError::SsrfBlocked { .. }
        ),
        "unexpected error: {err:?}"
    );
    srv.join().expect("server thread");
}

#[test]
fn mock_staged_binary_swap_relaunch_and_confirmed_boot() {
    let tmp = tempdir().expect("tempdir");
    let src_dir = tmp.path().join("src");
    let install_dir = tmp.path().join("install");
    let stage_dir = tmp.path().join("stage");
    let state_dir = tmp.path().join("state");
    for d in [&src_dir, &install_dir, &stage_dir, &state_dir] {
        std::fs::create_dir_all(d).expect("mkdir");
    }

    let v1_bin = compile_mock_rust_binary(&src_dir, "mock_v1", "1.0.0", 0);
    let target_bin = install_dir.join(if cfg!(windows) {
        "broomie.exe"
    } else {
        "broomie"
    });
    std::fs::copy(&v1_bin, &target_bin).expect("seed v1");

    let v2_ok_bin = compile_mock_rust_binary(&stage_dir, "staged_v2", "1.1.0", 0);
    let cli_staged = compile_mock_rust_binary(&stage_dir, "staged_cli", "1.1.0", 0);
    let cli_target = install_dir.join(if cfg!(windows) {
        "broomie-helper-cli.exe"
    } else {
        "broomie-helper-cli"
    });
    std::fs::copy(&v1_bin, &cli_target).expect("seed sibling cli v1");

    let mut manifest = stage_and_verify_update(&StageUpdateRequest {
        state_dir: state_dir.clone(),
        previous_version: "1.0.0".to_string(),
        target_version: "1.1.0".to_string(),
        sha256_verified: "a".repeat(64),
        method: UpdateMethod::BinarySwap,
        staged_binary: v2_ok_bin,
        target_binary: target_bin.clone(),
        relaunch_target: Some(target_bin.clone()),
        relaunch_args: Vec::new(),
        sibling_cli_staged: Some(cli_staged),
        sibling_cli_target: Some(cli_target.clone()),
        pending_msi: None,
        helper_binary_staged: None,
        helper_binary_target: None,
        macos_app_bundle: None,
        macos_launchctl_label: None,
        run_smoke_probe: true,
        already_swapped: false,
    })
    .expect("stage and verify");
    assert_eq!(manifest.state, HandoffState::PendingSwap);

    // Spawn a short-lived dummy child process simulating the quitting parent PID.
    let mut dummy_parent = Command::new(&v1_bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dummy parent");
    let mpath = handoff_manifest_path(&state_dir);
    manifest.parent_pid = dummy_parent.id();
    broomie_core::write_handoff_manifest_atomic(&mpath, &manifest).expect("update parent pid");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&mpath)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let outcome = run_staged_update_trampoline_with_options(
        &mpath,
        TrampolineOptions {
            parent_wait_timeout: Duration::from_secs(3),
            crash_watchdog_duration: Duration::from_millis(120),
        },
    )
    .expect("trampoline succeeds");
    drop(dummy_parent.wait());
    assert_eq!(outcome.state, HandoffState::AppliedUnverified);

    // Verify swapped target binary & sibling CLI report v1.1.0.
    let out = Command::new(&target_bin)
        .arg("--version")
        .output()
        .expect("run v2");
    assert!(String::from_utf8_lossy(&out.stdout).contains("1.1.0"));
    let cli_out = Command::new(&cli_target)
        .arg("--version")
        .output()
        .expect("run cli v2");
    assert!(String::from_utf8_lossy(&cli_out.stdout).contains("1.1.0"));

    // Confirm clean startup transitions AppliedUnverified -> Confirmed and cleans .old.
    let confirmed = confirm_post_update_boot(&state_dir)
        .expect("confirm boot")
        .expect("manifest");
    assert_eq!(confirmed.state, HandoffState::Confirmed);
    assert_eq!(
        read_handoff_manifest(&mpath)
            .expect("read")
            .expect("some")
            .state,
        HandoffState::Confirmed
    );
}

#[test]
fn crash_on_boot_triggers_automatic_old_backup_rollback() {
    let tmp = tempdir().expect("tempdir");
    let src_dir = tmp.path().join("src");
    let install_dir = tmp.path().join("install");
    let stage_dir = tmp.path().join("stage");
    let state_dir = tmp.path().join("state");
    for d in [&src_dir, &install_dir, &stage_dir, &state_dir] {
        std::fs::create_dir_all(d).expect("mkdir");
    }

    let v1_bin = compile_mock_rust_binary(&src_dir, "mock_v1_good", "1.0.0", 0);
    let target_bin = install_dir.join(if cfg!(windows) {
        "broomie.exe"
    } else {
        "broomie"
    });
    std::fs::copy(&v1_bin, &target_bin).expect("seed v1");

    // v2 passes `--version` smoke probe, then immediately crashes with exit code 42 on launch!
    let v2_crash_bin = compile_mock_rust_binary(&stage_dir, "staged_v2_crash", "2.0.0-bad", 42);

    let mut manifest = stage_and_verify_update(&StageUpdateRequest {
        state_dir: state_dir.clone(),
        previous_version: "1.0.0".to_string(),
        target_version: "2.0.0-bad".to_string(),
        sha256_verified: "b".repeat(64),
        method: UpdateMethod::BinarySwap,
        staged_binary: v2_crash_bin,
        target_binary: target_bin.clone(),
        relaunch_target: Some(target_bin.clone()),
        relaunch_args: Vec::new(),
        sibling_cli_staged: None,
        sibling_cli_target: None,
        pending_msi: None,
        helper_binary_staged: None,
        helper_binary_target: None,
        macos_app_bundle: None,
        macos_launchctl_label: None,
        run_smoke_probe: true,
        already_swapped: false,
    })
    .expect("smoke probe passes before crash launch");
    manifest.parent_pid = 0; // Parent already exited cleanly before trampoline check
    let mpath = handoff_manifest_path(&state_dir);
    broomie_core::write_handoff_manifest_atomic(&mpath, &manifest).expect("write manifest");

    let outcome = run_staged_update_trampoline_with_options(
        &mpath,
        TrampolineOptions {
            parent_wait_timeout: Duration::from_secs(1),
            crash_watchdog_duration: Duration::from_secs(2),
        },
    )
    .expect("trampoline returns rollback outcome cleanly");

    assert_eq!(outcome.state, HandoffState::RolledBack);
    let persisted = read_handoff_manifest(&mpath)
        .expect("read")
        .expect("manifest");
    assert_eq!(persisted.state, HandoffState::RolledBack);
    assert!(persisted.failure_reason.is_some());

    // Target binary MUST now be automatically restored to original healthy 1.0.0!
    let restored_out = Command::new(&target_bin)
        .arg("--version")
        .output()
        .expect("run restored v1");
    assert!(
        String::from_utf8_lossy(&restored_out.stdout).contains("1.0.0"),
        "expected rolled-back v1.0.0 binary, got `{}`",
        String::from_utf8_lossy(&restored_out.stdout)
    );
}
