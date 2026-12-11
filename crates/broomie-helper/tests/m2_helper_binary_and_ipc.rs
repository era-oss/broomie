use std::process::Command;

use broomie_helper::{
    HELPER_PROTOCOL_VERSION, HelperClient, HelperRequest, HelperResponse, HelperServer,
    HelperServerConfig, SafeIoPriority,
};
use tokio::sync::watch;

fn helper_bin() -> &'static str {
    env!("CARGO_BIN_EXE_broomie-helper")
}

#[test]
fn helper_cli_help_systemd_launchd_and_ebpf_probe_flags() -> Result<(), Box<dyn std::error::Error>>
{
    let help = Command::new(helper_bin()).arg("--help").output()?;
    assert!(
        help.status.success(),
        "--help should succeed: stderr={}",
        String::from_utf8_lossy(&help.stderr)
    );
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("--print-systemd-unit"));
    assert!(help_stdout.contains("--print-launchd-plist"));
    assert!(help_stdout.contains("--probe-ebpf"));
    assert!(help_stdout.contains("--allowed-sid"));

    let systemd = Command::new(helper_bin())
        .arg("--print-systemd-unit")
        .output()?;
    assert!(systemd.status.success());
    let systemd_out = String::from_utf8_lossy(&systemd.stdout);
    assert!(systemd_out.contains("[Unit]"));
    assert!(systemd_out.contains("[Service]"));
    assert!(systemd_out.contains("ExecStart="));

    let launchd = Command::new(helper_bin())
        .arg("--print-launchd-plist")
        .output()?;
    assert!(launchd.status.success());
    let launchd_out = String::from_utf8_lossy(&launchd.stdout);
    assert!(launchd_out.contains("<plist version=\"1.0\">"));
    assert!(launchd_out.contains("ProgramArguments"));

    let ebpf = Command::new(helper_bin()).arg("--probe-ebpf").output()?;
    assert!(ebpf.status.success());
    let ebpf_out = String::from_utf8_lossy(&ebpf.stdout);
    assert!(ebpf_out.contains("platform="));
    assert!(ebpf_out.contains("mode="));

    Ok(())
}

#[test]
fn helper_cli_rejects_invalid_allowed_sid_and_bad_args() -> Result<(), Box<dyn std::error::Error>> {
    for bad_sid in [
        "",
        "S-1-5-",
        "S-2-5-21-1000",
        "not-a-sid",
        "S-1-5-21-1-2-3-1000;(D;;GA;;;WD)",
        "S-1-5-21-1-2-3-abc",
    ] {
        let out = Command::new(helper_bin())
            .args(["--allowed-sid", bad_sid, "--print-systemd-unit"])
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "invalid --allowed-sid `{bad_sid}` should exit 2, got {:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid --allowed-sid"),
            "expected invalid --allowed-sid in stderr for `{bad_sid}`, got `{stderr}`"
        );
    }

    let missing_sid = Command::new(helper_bin()).arg("--allowed-sid").output()?;
    assert_eq!(missing_sid.status.code(), Some(2));

    let unknown_flag = Command::new(helper_bin())
        .arg("--nonexistent-flag")
        .output()?;
    assert_eq!(unknown_flag.status.code(), Some(2));

    let bad_socket = Command::new(helper_bin())
        .args(["--socket", "relative-path.sock", "--probe-ebpf"])
        .output()?;
    assert_eq!(bad_socket.status.code(), Some(2));

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn unix_helper_binary_foreground_ipc_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;
    use tempfile::tempdir;

    let tmp = tempdir()?;
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir)?;
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))?;
    let sock_path = sock_dir.join("helper.sock");

    let mut child = Command::new(helper_bin())
        .arg("--foreground")
        .arg("--socket")
        .arg(&sock_path)
        .spawn()?;

    let mut bound = false;
    for _ in 0..80 {
        if sock_path.exists() {
            bound = true;
            break;
        }
        if let Some(status) = child.try_wait()? {
            return Err(format!("broomie-helper exited prematurely: {status}").into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if !bound {
        drop(child.kill());
        drop(child.wait());
        return Err("timed out waiting for helper socket".into());
    }

    let client = HelperClient::new(&sock_path);
    let test_res: Result<(), Box<dyn std::error::Error>> = async {
        let (proto, caps) = client.ping().await?;
        assert_eq!(proto, HELPER_PROTOCOL_VERSION);
        assert!(!caps.platform.is_empty());

        let lock_resp = client
            .call(&HelperRequest::InspectSystemLocks {
                target_paths: vec![sock_path.clone()],
            })
            .await?;
        assert!(!matches!(lock_resp, HelperResponse::Rejected { .. }));

        let bad_frame = client.send_raw_json(r#"{"op":"unknown_op"}"#).await?;
        assert!(matches!(bad_frame, HelperResponse::Rejected { .. }));

        let boost_res = client
            .call(&HelperRequest::AdjustPrioritySafe {
                pid: std::process::id(),
                start_time_secs: 0,
                cpu_nice: -5,
                io_class: SafeIoPriority::BestEffortLow,
            })
            .await?;
        assert!(matches!(boost_res, HelperResponse::Rejected { .. }));

        Ok(())
    }
    .await;

    drop(child.kill());
    drop(child.wait());
    test_res
}

#[cfg(unix)]
#[tokio::test]
async fn unix_helper_server_shutdown_and_cleanup_removes_socket()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    let tmp = tempdir()?;
    let sock_dir = tmp.path().join("srv");
    std::fs::create_dir_all(&sock_dir)?;
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))?;
    let sock_path = sock_dir.join("srv.sock");

    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(tmp.path())?);
    let mut server = HelperServer::bind(HelperServerConfig {
        socket_path: sock_path.clone(),
        allowed_uid: uid,
        allowed_sid: None,
    })
    .await?;
    assert_eq!(server.socket_path(), sock_path.as_path());
    assert!(sock_path.exists());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        let res = server.run_until_shutdown(shutdown_rx).await;
        server.cleanup();
        res
    });

    let client = HelperClient::new(&sock_path);
    let (ver, _) = client.ping().await?;
    assert_eq!(ver, HELPER_PROTOCOL_VERSION);

    shutdown_tx.send(true)?;
    handle.await??;
    assert!(!sock_path.exists());
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn windows_named_pipe_live_ipc_and_sid_verification_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let sid = broomie_helper::peer_auth::current_user_sid_string()
        .ok_or("current_user_sid_string returned None")?;
    broomie_helper::peer_auth::validate_windows_sid_format(&sid)?;
    let sddl = broomie_helper::build_helper_pipe_sddl(&sid)?;
    assert!(!sddl.contains("O:"));

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pipe_path = PathBuf::from(format!(
        r"\\.\pipe\broomie-m2-live-{}-{nanos}",
        std::process::id()
    ));

    let mut server = HelperServer::bind(HelperServerConfig {
        socket_path: pipe_path.clone(),
        allowed_uid: 0,
        allowed_sid: Some(sid.clone()),
    })
    .await?;
    assert_eq!(server.socket_path(), pipe_path.as_path());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move { server.run_until_shutdown(shutdown_rx).await });

    let client = HelperClient::new(&pipe_path);
    let (proto, caps) = tokio::time::timeout(Duration::from_secs(5), client.ping()).await??;
    assert_eq!(proto, HELPER_PROTOCOL_VERSION);
    assert_eq!(caps.platform, "windows");

    let lock_resp = tokio::time::timeout(
        Duration::from_secs(5),
        client.call(&HelperRequest::InspectSystemLocks {
            target_paths: vec![PathBuf::from(r"C:\Windows\System32\ntdll.dll")],
        }),
    )
    .await??;
    assert!(!matches!(lock_resp, HelperResponse::Rejected { .. }));

    let bad_frame = tokio::time::timeout(
        Duration::from_secs(5),
        client.send_raw_json(r#"{"op":"unknown_op"}"#),
    )
    .await??;
    assert!(matches!(bad_frame, HelperResponse::Rejected { .. }));

    let boost_res = tokio::time::timeout(
        Duration::from_secs(5),
        client.call(&HelperRequest::AdjustPrioritySafe {
            pid: std::process::id(),
            start_time_secs: 0,
            cpu_nice: -5,
            io_class: SafeIoPriority::BestEffortLow,
        }),
    )
    .await??;
    assert!(matches!(boost_res, HelperResponse::Rejected { .. }));

    shutdown_tx.send(true)?;
    let server_res = tokio::time::timeout(Duration::from_secs(5), server_task).await?;
    server_res??;

    // A pipe configured for a different SID must fail closed when our user SID connects.
    let mismatch_pipe = PathBuf::from(format!(
        r"\\.\pipe\broomie-m2-mismatch-{}-{nanos}",
        std::process::id()
    ));
    let mismatched_sid = if sid == "S-1-5-21-100-200-300-1999" {
        "S-1-5-21-100-200-300-1998".to_string()
    } else {
        "S-1-5-21-100-200-300-1999".to_string()
    };
    let mut strict_server = HelperServer::bind(HelperServerConfig {
        socket_path: mismatch_pipe.clone(),
        allowed_uid: 0,
        allowed_sid: Some(mismatched_sid),
    })
    .await?;
    let (strict_tx, strict_rx) = watch::channel(false);
    let strict_task =
        tokio::spawn(async move { strict_server.run_until_shutdown(strict_rx).await });

    let strict_client = HelperClient::new(&mismatch_pipe);
    let denied = tokio::time::timeout(Duration::from_secs(5), strict_client.ping()).await?;
    assert!(denied.is_err(), "mismatched SID server must deny client");

    strict_tx.send(true)?;
    let strict_res = tokio::time::timeout(Duration::from_secs(5), strict_task).await?;
    strict_res??;

    Ok(())
}
