#![allow(clippy::expect_used)]

use std::path::PathBuf;

use broomie_helper::peer_auth::{build_helper_pipe_sddl, validate_helper_socket_override};
use broomie_helper::priority::{
    PriorityTargetContext, adjust_priority_safe, validate_priority_request,
};
#[cfg(unix)]
use broomie_helper::protocol::HELPER_PROTOCOL_VERSION;
use broomie_helper::protocol::{
    EbpfEventFilter, HelperError, HelperRejectCode, HelperRequest, HelperResponse,
    MAX_EBPF_EVENTS_PER_CALL, MAX_EBPF_TIMEOUT_MS, MAX_HELPER_FRAME_BYTES, MAX_LOCK_TARGET_PATHS,
    SafeIoPriority, parse_helper_request_frame, read_bounded_frame, write_json_frame,
};
use broomie_helper::server::serve_stream_with_verified_uid;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[test]
fn v100_helper_socket_override_and_windows_sddl_validation() {
    // 1. validate_helper_socket_override rejects unsafe paths
    for bad_override in [
        "",
        "   ",
        "/tmp/bad\0.sock",
        "/tmp/bad\n.sock",
        "/tmp/bad\x1b.sock",
    ] {
        assert!(
            matches!(
                validate_helper_socket_override(bad_override),
                Err(HelperError::InvalidEndpoint(_))
            ),
            "expected InvalidEndpoint for {bad_override:?}"
        );
    }

    #[cfg(unix)]
    {
        assert!(matches!(
            validate_helper_socket_override("relative/helper.sock"),
            Err(HelperError::InvalidEndpoint(_))
        ));
        assert!(matches!(
            validate_helper_socket_override("/tmp/../etc/helper.sock"),
            Err(HelperError::InvalidEndpoint(_))
        ));
        let too_long = format!("/tmp/{}/helper.sock", "a".repeat(100));
        assert!(matches!(
            validate_helper_socket_override(&too_long),
            Err(HelperError::InvalidEndpoint(_))
        ));
        let valid = validate_helper_socket_override("/tmp/broomie-v100-helper.sock")
            .expect("valid absolute socket override");
        assert_eq!(valid, PathBuf::from("/tmp/broomie-v100-helper.sock"));
    }

    // 2. Windows SDDL builder scopes strictly to SY + LS + target SID (no O:{sid} owner)
    // and rejects malformed SIDs.
    let target_sid = "S-1-5-21-100200300-400500600-700800900-1001";
    let sddl = build_helper_pipe_sddl(target_sid).expect("valid SID must build SDDL");
    assert!(sddl.starts_with("D:P"));
    assert!(!sddl.contains("O:"));
    assert!(sddl.contains("(A;;GA;;;SY)"));
    assert!(sddl.contains("(A;;GA;;;LS)"));
    assert!(sddl.contains(&format!("(A;;GA;;;{target_sid})")));
    for forbidden_ace in [
        ";;;WD)",
        ";;;AU)",
        concat!(";;;B", "A)"),
        ";;;BU)",
        ";;;AN)",
    ] {
        assert!(
            !sddl.contains(forbidden_ace),
            "SDDL must not grant access to {forbidden_ace}: {sddl}"
        );
    }

    let over_128_sid = format!("S-1-5-21-{}", "1".repeat(125));
    for bad_sid in [
        "",
        "invalid-sid",
        "S-2-5-21-100-200-300-1001",
        "S-1-",
        "S-1-5-21-abc-1001",
        "S-1-5-21-100-",
        "S-1-5-21-1)(A;;GA;;;WD",
        over_128_sid.as_str(),
    ] {
        assert!(
            matches!(
                build_helper_pipe_sddl(bad_sid),
                Err(HelperError::InvalidEndpoint(_))
            ),
            "malformed SID {bad_sid:?} must be rejected"
        );
    }
}

#[tokio::test]
async fn v100_helper_uid_mismatch_rejected_before_frame_parse() {
    let (mut client_side, server_side) = tokio::io::duplex(4096);
    // Write malformed JSON that would trigger OutOfScopeRpc if parsed: UID check must fail first.
    client_side
        .write_all(b"{{{poisoned-never-parsed\n")
        .await
        .expect("write poisoned bytes");

    let res = serve_stream_with_verified_uid(server_side, 2001, 1000).await;
    assert!(
        matches!(res, Err(HelperError::UnauthorizedPeer(_))),
        "UID mismatch must return UnauthorizedPeer, got: {res:?}"
    );

    let mut reader = BufReader::new(client_side);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("read response");
    let resp: HelperResponse = serde_json::from_str(&line).expect("parse Rejected response");
    assert!(matches!(
        resp,
        HelperResponse::Rejected {
            code: HelperRejectCode::UnauthorizedPeer,
            ..
        }
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn v100_helper_unix_permissions_live_peer_uid_and_rpc_isolation() {
    use std::os::unix::fs::PermissionsExt;

    use broomie_helper::peer_auth::{
        validate_unix_dir_metadata, validate_unix_socket_metadata, verify_peer_uid,
    };
    use broomie_helper::{HelperClient, HelperServer, HelperServerConfig};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::watch;

    let tmp = if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && std::path::Path::new(&runtime_dir).as_os_str().len() <= 64
        && std::path::Path::new(&runtime_dir).is_dir()
        && let Ok(td) = tempfile::Builder::new()
            .prefix("v100-bh-")
            .tempdir_in(&runtime_dir)
    {
        td
    } else if let Ok(td) = tempfile::Builder::new()
        .prefix("v100-bh-")
        .tempdir_in("/tmp")
    {
        td
    } else {
        tempfile::Builder::new()
            .prefix("v100-bh-")
            .tempdir()
            .expect("short socket tempdir")
    };
    let sock_dir = tmp.path().join("sockdir");
    let sock_path = sock_dir.join("helper.sock");
    let uid = nix::unistd::geteuid().as_raw();

    let server = HelperServer::bind(HelperServerConfig {
        socket_path: sock_path.clone(),
        allowed_uid: uid,
        allowed_sid: None,
    })
    .await
    .expect("bind HelperServer");

    // Verify 0o700 dir and 0o600 socket perms.
    let dir_meta = std::fs::symlink_metadata(&sock_dir).expect("dir meta");
    let sock_meta = std::fs::symlink_metadata(&sock_path).expect("sock meta");
    assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
    assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600);
    validate_unix_dir_metadata(&sock_dir, &dir_meta).expect("0o700 dir passes");
    validate_unix_socket_metadata(&sock_path, &sock_meta).expect("0o600 sock passes");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move {
        let mut srv = server;
        srv.run_until_shutdown(shutdown_rx)
            .await
            .expect("helper server shutdown");
    });

    let client = HelperClient::new(&sock_path);
    let (ver, caps) = client.ping().await.expect("ping live helper");
    assert_eq!(ver, HELPER_PROTOCOL_VERSION);
    assert!(!caps.platform.is_empty());

    // Live unknown ops must return OutOfScopeRpc.
    for bad_op_json in [
        r#"{"op":"SendSignal","pid":123,"signal":"SIGKILL"}"#,
        r#"{"op":"KillProcess","pid":123}"#,
        r#"{"op":"DeleteFile","path":"/tmp/x"}"#,
        r#"{"op":"RunShell","cmd":"id"}"#,
    ] {
        let resp = client
            .send_raw_json(bad_op_json)
            .await
            .expect("send raw json");
        assert!(
            matches!(
                resp,
                HelperResponse::Rejected {
                    code: HelperRejectCode::OutOfScopeRpc,
                    ..
                }
            ),
            "expected OutOfScopeRpc for {bad_op_json}, got {resp:?}"
        );
    }

    // Live AdjustPrioritySafe on real spawned sleep child: PidReuseMismatch, valid lower, boost denied.
    let mut child = std::process::Command::new("sleep")
        .arg("10")
        .spawn()
        .expect("spawn sleep child");
    let child_pid = child.id();
    let backend = broomie_platform::SysProcessBackend::new();
    let info = broomie_platform::ProcessInspector::inspect_process_light(&backend, child_pid)
        .expect("inspect child")
        .expect("child exists");

    let reuse = client
        .call(&HelperRequest::AdjustPrioritySafe {
            pid: child_pid,
            start_time_secs: info.start_time_secs.saturating_add(99),
            cpu_nice: 10,
            io_class: SafeIoPriority::Unchanged,
        })
        .await
        .expect("call with wrong start_time_secs");
    assert!(matches!(
        reuse,
        HelperResponse::Rejected {
            code: HelperRejectCode::PidReuseMismatch,
            ..
        }
    ));

    let (applied_nice, _) = client
        .adjust_priority_safe(
            child_pid,
            info.start_time_secs,
            10,
            SafeIoPriority::BestEffortLow,
        )
        .await
        .expect("valid priority lowering 0 -> 10");
    assert_eq!(applied_nice, 10);

    let boost = client
        .call(&HelperRequest::AdjustPrioritySafe {
            pid: child_pid,
            start_time_secs: info.start_time_secs,
            cpu_nice: 5,
            io_class: SafeIoPriority::Unchanged,
        })
        .await
        .expect("attempt priority boost 10 -> 5");
    assert!(matches!(
        boost,
        HelperResponse::Rejected {
            code: HelperRejectCode::InvalidNiceValue,
            ..
        }
    ));

    drop(child.kill());
    drop(child.wait());

    // Insecure socket permissions (0o644 / 0o666) must be rejected by HelperClient & metadata validator.
    for bad_mode in [0o644, 0o666] {
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(bad_mode))
            .expect("chmod socket");
        let meta = std::fs::symlink_metadata(&sock_path).expect("sock meta");
        assert!(matches!(
            validate_unix_socket_metadata(&sock_path, &meta),
            Err(HelperError::UnauthorizedPeer(_))
        ));
        assert!(matches!(
            client.ping().await,
            Err(HelperError::UnauthorizedPeer(_))
        ));
    }
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .expect("restore 0o600");

    // Insecure directory permissions (0o755) must be rejected.
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o755)).expect("chmod 755");
    let bad_dir_meta = std::fs::symlink_metadata(&sock_dir).expect("dir meta");
    assert!(matches!(
        validate_unix_dir_metadata(&sock_dir, &bad_dir_meta),
        Err(HelperError::UnauthorizedPeer(_))
    ));
    assert!(matches!(
        client.ping().await,
        Err(HelperError::UnauthorizedPeer(_))
    ));
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
        .expect("restore 0o700");

    // Symlink socket must be rejected.
    let symlink_sock = sock_dir.join("sym.sock");
    std::os::unix::fs::symlink(&sock_path, &symlink_sock).expect("symlink sock");
    let sym_meta = std::fs::symlink_metadata(&symlink_sock).expect("sym meta");
    assert!(matches!(
        validate_unix_socket_metadata(&symlink_sock, &sym_meta),
        Err(HelperError::UnauthorizedPeer(_))
    ));

    if shutdown_tx.send(true).is_err() {
        // Server task already exited.
    }
    drop(server_task.await);

    // Live UnixStream SO_PEERCRED / LOCAL_PEERCRED UID mismatch check.
    let peer_sock = sock_dir.join("peer.sock");
    let listener = UnixListener::bind(&peer_sock).expect("bind peer test sock");
    let connect_fut = UnixStream::connect(&peer_sock);
    let accept_fut = listener.accept();
    let (client_res, accept_res) = tokio::join!(connect_fut, accept_fut);
    let _client_stream = client_res.expect("connect peer test sock");
    let (server_stream, _) = accept_res.expect("accept peer test sock");

    assert_eq!(
        verify_peer_uid(&server_stream, uid).expect("matching UID succeeds"),
        uid
    );
    let mismatched_uid = uid.saturating_add(1);
    assert!(
        matches!(
            verify_peer_uid(&server_stream, mismatched_uid),
            Err(HelperError::UnauthorizedPeer(_))
        ),
        "mismatched peer UID must fail with UnauthorizedPeer"
    );
}

#[tokio::test]
async fn v100_helper_strict_4_rpcs_deny_unknown_fields_and_bounds() {
    assert_eq!(MAX_HELPER_FRAME_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_EBPF_EVENTS_PER_CALL, 4096);
    assert_eq!(MAX_EBPF_TIMEOUT_MS, 30_000);
    assert_eq!(MAX_LOCK_TARGET_PATHS, 256);

    // 1. All 4 operational RPCs + Ping parse cleanly when well-formed and within bounds.
    for valid in [
        r#"{"op":"Ping"}"#,
        r#"{"op":"StreamEbpfEvents","filter":{"pids":[123],"kinds":["process_exec"]},"max_events":16,"timeout_ms":500}"#,
        r#"{"op":"InspectSystemLocks","target_paths":["/tmp"]}"#,
        r#"{"op":"AdjustPrioritySafe","pid":1234,"start_time_secs":42,"cpu_nice":10,"io_class":"idle"}"#,
        r#"{"op":"ReadPrivilegedSensors","device_paths":["/sys/class/hwmon"]}"#,
    ] {
        parse_helper_request_frame(valid).expect("valid RPC must parse");
    }

    // 2. Unknown "op" values and deny_unknown_fields on every variant & nested struct -> OutOfScopeRpc.
    for bad in [
        r#"{"op":"SendSignal","pid":123,"signal":"SIGTERM"}"#,
        r#"{"op":"KillProcess","pid":123,"force":true}"#,
        r#"{"op":"DeleteFile","path":"/tmp/x"}"#,
        r#"{"op":"RunShell","cmd":"rm -rf /"}"#,
        r#"{"op":"Ping","extra":1}"#,
        r#"{"op":"StreamEbpfEvents","filter":{"pids":[],"kinds":[]},"max_events":1,"timeout_ms":1,"extra":1}"#,
        r#"{"op":"StreamEbpfEvents","filter":{"pids":[],"kinds":[],"extra":1},"max_events":1,"timeout_ms":1}"#,
        r#"{"op":"InspectSystemLocks","target_paths":["/tmp"],"extra":1}"#,
        r#"{"op":"AdjustPrioritySafe","pid":123,"start_time_secs":1,"cpu_nice":10,"io_class":"unchanged","extra":1}"#,
        r#"{"op":"ReadPrivilegedSensors","device_paths":[],"extra":1}"#,
        r#"{"missing_op":true}"#,
        r#"[]"#,
    ] {
        let err = parse_helper_request_frame(bad).expect_err("must reject unknown op/field");
        assert_eq!(
            err.0,
            HelperRejectCode::OutOfScopeRpc,
            "expected OutOfScopeRpc for {bad}, got {err:?}"
        );
    }

    // HelperResponse & nested response structs also enforce deny_unknown_fields.
    for bad_resp in [
        r#"{"status":"Pong","version":1,"capabilities":{"platform":"linux","ebpf_mode":{"kind":"core_ebpf_active"},"priority_adjust_supported":true,"lock_inspection_supported":true,"sensor_read_supported":true},"extra":1}"#,
        r#"{"status":"SystemLocks","locks":[],"extra":1}"#,
        r#"{"status":"SystemLocks","locks":[{"pid":1,"process_name":"x","path":"/tmp","mode":"read","extra":1}]}"#,
        r#"{"status":"EbpfEvents","mode":{"kind":"user_space_fallback","reason":"ok","extra":1},"events":[]}"#,
        r#"{"status":"EbpfEvents","mode":{"kind":"core_ebpf_active"},"events":[{"timestamp_ms":1,"kind":"file_open","pid":1,"comm":"x","detail":"y","extra":1}]}"#,
        r#"{"status":"PrivilegedSensors","readings":[{"device_path":"/sys/class/hwmon","label":"t","kind":"thermal_celsius","value":42.0,"unit":"C","extra":1}]}"#,
    ] {
        assert!(
            serde_json::from_str::<HelperResponse>(bad_resp).is_err(),
            "response must deny unknown fields: {bad_resp}"
        );
    }

    // 3. Event / timeout / path bounds enforced.
    for req in [
        HelperRequest::StreamEbpfEvents {
            filter: EbpfEventFilter::default(),
            max_events: 0,
            timeout_ms: 100,
        },
        HelperRequest::StreamEbpfEvents {
            filter: EbpfEventFilter::default(),
            max_events: MAX_EBPF_EVENTS_PER_CALL + 1,
            timeout_ms: 100,
        },
        HelperRequest::StreamEbpfEvents {
            filter: EbpfEventFilter::default(),
            max_events: 16,
            timeout_ms: MAX_EBPF_TIMEOUT_MS + 1,
        },
        HelperRequest::StreamEbpfEvents {
            filter: EbpfEventFilter {
                pids: vec![1; MAX_LOCK_TARGET_PATHS + 1],
                kinds: Vec::new(),
            },
            max_events: 16,
            timeout_ms: 100,
        },
        HelperRequest::InspectSystemLocks {
            target_paths: Vec::new(),
        },
        HelperRequest::InspectSystemLocks {
            target_paths: vec![PathBuf::from("/tmp"); MAX_LOCK_TARGET_PATHS + 1],
        },
        HelperRequest::ReadPrivilegedSensors {
            device_paths: vec![PathBuf::from("/sys/class/hwmon"); MAX_LOCK_TARGET_PATHS + 1],
        },
    ] {
        let err = req
            .validate_bounds()
            .expect_err("out-of-bounds request must fail");
        assert_eq!(err.0, HelperRejectCode::BoundsExceeded);
    }

    // 4. Frame bounds (MAX_HELPER_FRAME_BYTES = 4 MiB) enforced on both read and write.
    let oversized_bytes = vec![b'x'; MAX_HELPER_FRAME_BYTES + 16];
    let mut cursor = BufReader::new(std::io::Cursor::new(oversized_bytes));
    assert!(matches!(
        read_bounded_frame(&mut cursor).await,
        Err(HelperError::FrameError(_))
    ));

    let oversized_payload = "x".repeat(MAX_HELPER_FRAME_BYTES);
    let mut sink = Vec::new();
    assert!(matches!(
        write_json_frame(&mut sink, &oversized_payload).await,
        Err(HelperError::FrameError(_))
    ));

    // Path bounds on locks and sensors.
    assert_eq!(
        broomie_helper::locks::validate_lock_target_paths(&[PathBuf::from("relative/path")])
            .expect_err("relative lock path")
            .0,
        HelperRejectCode::InvalidPath
    );
    assert_eq!(
        broomie_helper::locks::validate_lock_target_paths(&[PathBuf::from("/tmp/../etc")])
            .expect_err("traversal lock path")
            .0,
        HelperRejectCode::InvalidPath
    );
    assert_eq!(
        broomie_helper::sensors::read_privileged_sensors(&[PathBuf::from("/etc/passwd")])
            .expect_err("non-sys/dev sensor path")
            .0,
        HelperRejectCode::InvalidPath
    );
}

#[test]
fn v100_helper_adjust_priority_safe_enforces_all_guardrails() {
    let base_ctx = PriorityTargetContext {
        pid: 4242,
        ppid: Some(1000),
        name: "cargo-build".to_string(),
        start_time_secs: 1_700_000_000,
        target_uid: 1000,
        current_nice: 5,
        is_realtime_scheduler: false,
        is_protected_ancestor_or_self: false,
        is_critical_session: false,
    };

    // Valid lowering (5 -> 5, 5 -> 19) passes.
    assert!(validate_priority_request(&base_ctx, 4242, 1_700_000_000, 5, 1000).is_ok());
    assert!(validate_priority_request(&base_ctx, 4242, 1_700_000_000, 19, 1000).is_ok());

    // cpu_nice < 0 and > 19 rejected.
    for bad_nice in [i8::MIN, -20, -1, 20, 127] {
        assert_eq!(
            validate_priority_request(&base_ctx, 4242, 1_700_000_000, bad_nice, 1000)
                .expect_err("nice out of 0..=19")
                .0,
            HelperRejectCode::InvalidNiceValue
        );
    }

    // Priority boost (< current_nice) rejected.
    assert_eq!(
        validate_priority_request(&base_ctx, 4242, 1_700_000_000, 4, 1000)
            .expect_err("boost < current_nice")
            .0,
        HelperRejectCode::InvalidNiceValue
    );

    // Cross-UID rejected.
    assert_eq!(
        validate_priority_request(&base_ctx, 4242, 1_700_000_000, 10, 1001)
            .expect_err("cross-UID")
            .0,
        HelperRejectCode::CrossUidDenied
    );

    // start_time_secs == 0 and PID reuse mismatch rejected.
    for bad_start in [0, 1_700_000_001] {
        assert_eq!(
            validate_priority_request(&base_ctx, 4242, bad_start, 10, 1000)
                .expect_err("start_time_secs == 0 or mismatch")
                .0,
            HelperRejectCode::PidReuseMismatch
        );
    }

    // pid <= 1 rejected.
    for pid in [0, 1] {
        let mut ctx = base_ctx.clone();
        ctx.pid = pid;
        assert_eq!(
            validate_priority_request(&ctx, pid, 1_700_000_000, 10, 1000)
                .expect_err("pid <= 1")
                .0,
            HelperRejectCode::ProtectedProcess
        );
    }

    // Self / ancestor flag rejected.
    let mut self_ctx = base_ctx.clone();
    self_ctx.is_protected_ancestor_or_self = true;
    assert_eq!(
        validate_priority_request(&self_ctx, 4242, 1_700_000_000, 10, 1000)
            .expect_err("self/ancestor")
            .0,
        HelperRejectCode::ProtectedProcess
    );

    // Realtime scheduler rejected.
    let mut rt_ctx = base_ctx.clone();
    rt_ctx.is_realtime_scheduler = true;
    assert_eq!(
        validate_priority_request(&rt_ctx, 4242, 1_700_000_000, 10, 1000)
            .expect_err("realtime scheduler")
            .0,
        HelperRejectCode::ProtectedProcess
    );

    // Critical session flag & critical compositor/audio session process names rejected.
    let mut crit_ctx = base_ctx.clone();
    crit_ctx.is_critical_session = true;
    assert_eq!(
        validate_priority_request(&crit_ctx, 4242, 1_700_000_000, 10, 1000)
            .expect_err("critical session flag")
            .0,
        HelperRejectCode::ProtectedProcess
    );

    for critical_proc in [
        "pipewire",
        "pipewire-pulse",
        "pulseaudio",
        "jackd",
        "wireplumber",
        "coreaudiod",
        "audiodg.exe",
        "sway",
        "Hyprland",
        "kwin_wayland",
        "kwin_x11",
        "gnome-shell",
        "WindowServer",
        "dwm.exe",
        "csrss.exe",
        "dbus-daemon",
        "dbus-broker",
        "systemd",
        "launchd",
        "broomie",
        "broomie-helper",
    ] {
        let mut p_ctx = base_ctx.clone();
        p_ctx.name = critical_proc.to_string();
        assert_eq!(
            validate_priority_request(&p_ctx, 4242, 1_700_000_000, 10, 1000)
                .expect_err("critical compositor/audio/session process")
                .0,
            HelperRejectCode::ProtectedProcess,
            "{critical_proc} must be protected"
        );
    }

    // Live OS checks for pid <= 1, self PID, and ancestor PIDs.
    #[cfg(unix)]
    let peer_uid = nix::unistd::geteuid().as_raw();
    #[cfg(not(unix))]
    let peer_uid = 1000;

    for pid in [0_u32, 1_u32, std::process::id()] {
        assert_eq!(
            adjust_priority_safe(pid, 1, 10, SafeIoPriority::Unchanged, peer_uid)
                .expect_err("pid <= 1 or self PID")
                .0,
            HelperRejectCode::ProtectedProcess
        );
    }

    use broomie_platform::{ProcessInspector, SysProcessBackend};
    let backend = SysProcessBackend::new();
    let ancestors = backend
        .try_protected_ancestor_pids()
        .expect("resolve ancestor PIDs");
    for ancestor_pid in ancestors {
        if ancestor_pid > 1 && ancestor_pid != std::process::id() {
            let res =
                adjust_priority_safe(ancestor_pid, 1, 10, SafeIoPriority::Unchanged, peer_uid);
            assert!(
                matches!(res, Err((HelperRejectCode::ProtectedProcess, _))),
                "ancestor PID {ancestor_pid} must be protected, got: {res:?}"
            );
            break;
        }
    }
}
