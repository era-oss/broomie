#![allow(clippy::expect_used)]

#[cfg(unix)]
use std::path::PathBuf;

use broomie_helper::EbpfProbeMode;
use broomie_helper::ebpf::{evaluate_ebpf_probe, stream_ebpf_events};
#[cfg(unix)]
use broomie_helper::peer_auth::validate_helper_socket_override;
use broomie_helper::priority::{
    PriorityTargetContext, adjust_priority_safe, validate_priority_request,
};
use broomie_helper::protocol::{
    EbpfEventFilter, HelperRejectCode, HelperResponse, SafeIoPriority, parse_helper_request_frame,
};
#[cfg(unix)]
use broomie_helper::protocol::{
    HelperRequest, MAX_EBPF_EVENTS_PER_CALL, MAX_EBPF_TIMEOUT_MS, MAX_HELPER_FRAME_BYTES,
    MAX_LOCK_TARGET_PATHS,
};
#[cfg(unix)]
use broomie_helper::{HelperClient, HelperServer, HelperServerConfig};
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::sync::watch;

#[test]
fn deny_unknown_fields_and_invalid_signal_rpcs_rejected_as_out_of_scope() {
    for raw in [
        // Invalid/out-of-scope signal RPCs
        r#"{"op":"SendSignal","pid":1234,"signal":"SIGKILL"}"#,
        r#"{"op":"SendSignal","pid":1234,"signal":"SIGSTOP"}"#,
        r#"{"op":"KillProcess","pid":1234,"force":true}"#,
        r#"{"op":"SignalTree","pid":1234,"sig":9}"#,
        // Unknown fields on every valid variant + nested EbpfEventFilter
        r#"{"op":"Ping","extra":true}"#,
        r#"{"op":"StreamEbpfEvents","filter":{"pids":[],"kinds":[]},"max_events":10,"timeout_ms":100,"extra":1}"#,
        r#"{"op":"StreamEbpfEvents","filter":{"pids":[],"kinds":[],"extra_nested":"x"},"max_events":10,"timeout_ms":100}"#,
        r#"{"op":"InspectSystemLocks","target_paths":["/tmp"],"extra":1}"#,
        r#"{"op":"AdjustPrioritySafe","pid":100,"start_time_secs":1,"cpu_nice":10,"io_class":"idle","signal":"SIGKILL"}"#,
        r#"{"op":"ReadPrivilegedSensors","device_paths":[],"extra":1}"#,
        // Invalid enum variants / type mismatches
        r#"{"op":"AdjustPrioritySafe","pid":100,"start_time_secs":1,"cpu_nice":10,"io_class":"realtime"}"#,
        r#"{"op":"AdjustPrioritySafe","pid":100,"start_time_secs":1,"cpu_nice":200,"io_class":"idle"}"#,
        r#"{"op":"StreamEbpfEvents","filter":{"pids":[],"kinds":["kernel_write"]},"max_events":10,"timeout_ms":100}"#,
        r#"{"op":"StreamEbpfEvents","filter":{"pids":[],"kinds":[]},"max_events":-1,"timeout_ms":100}"#,
    ] {
        let err = parse_helper_request_frame(raw).expect_err("must reject unknown/invalid RPC");
        assert_eq!(
            err.0,
            HelperRejectCode::OutOfScopeRpc,
            "expected OutOfScopeRpc for {raw}, got {err:?}"
        );
    }

    // HelperResponse also rejects unknown fields
    assert!(
        serde_json::from_str::<HelperResponse>(r#"{"status":"SystemLocks","locks":[],"extra":1}"#)
            .is_err()
    );
}

#[test]
fn priority_guardrails_boundary_and_cross_uid_enforcement() {
    let ctx = PriorityTargetContext {
        pid: 5555,
        ppid: Some(1000),
        name: "worker-proc".to_string(),
        start_time_secs: 1_700_000_000,
        target_uid: 1000,
        current_nice: 0,
        is_realtime_scheduler: false,
        is_protected_ancestor_or_self: false,
        is_critical_session: false,
    };

    // nice < 0 rejected even at boundary (-1, -20, i8::MIN)
    for neg in [i8::MIN, -20, -1] {
        assert_eq!(
            validate_priority_request(&ctx, 5555, 1_700_000_000, neg, 1000)
                .expect_err("negative nice must fail")
                .0,
            HelperRejectCode::InvalidNiceValue
        );
    }

    // nice > 19 rejected
    assert_eq!(
        validate_priority_request(&ctx, 5555, 1_700_000_000, 20, 1000)
            .expect_err("nice > 19 must fail")
            .0,
        HelperRejectCode::InvalidNiceValue
    );

    // nice == 0 when current_nice == 0 is allowed (not a boost)
    assert!(validate_priority_request(&ctx, 5555, 1_700_000_000, 0, 1000).is_ok());

    // Priority boost when current_nice == 5 (nice == 4 < 5) rejected
    let mut raised = ctx.clone();
    raised.current_nice = 5;
    assert_eq!(
        validate_priority_request(&raised, 5555, 1_700_000_000, 4, 1000)
            .expect_err("boost must fail")
            .0,
        HelperRejectCode::InvalidNiceValue
    );

    // Cross-UID rejected for non-root peer (including target_uid = 0)
    let mut root_target = ctx.clone();
    root_target.target_uid = 0;
    assert_eq!(
        validate_priority_request(&root_target, 5555, 1_700_000_000, 10, 1000)
            .expect_err("cross-UID to root target must fail")
            .0,
        HelperRejectCode::CrossUidDenied
    );

    // start_time_secs == 0 rejected
    assert_eq!(
        validate_priority_request(&ctx, 5555, 0, 10, 1000)
            .expect_err("zero start_time_secs must fail")
            .0,
        HelperRejectCode::PidReuseMismatch
    );

    // Protected self/ancestor rejected on live OS helper
    let self_pid = std::process::id();
    let self_err = adjust_priority_safe(self_pid, 1, 10, SafeIoPriority::Unchanged, 1000)
        .expect_err("self PID must be protected");
    assert_eq!(self_err.0, HelperRejectCode::ProtectedProcess);

    let pid1_err = adjust_priority_safe(1, 1, 10, SafeIoPriority::Unchanged, 1000)
        .expect_err("PID 1 must be protected");
    assert_eq!(pid1_err.0, HelperRejectCode::ProtectedProcess);
}

#[test]
fn ebpf_userspace_fallback_always_clean_when_unprivileged_or_non_linux() {
    let unpriv = evaluate_ebpf_probe("linux", Some("6.12.0"), true, Some(0));
    assert!(matches!(
        unpriv.mode,
        EbpfProbeMode::UserSpaceFallback { .. }
    ));

    let cap_bpf_only = evaluate_ebpf_probe("linux", Some("6.12.0"), true, Some(1u64 << 39));
    assert!(matches!(
        cap_bpf_only.mode,
        EbpfProbeMode::UserSpaceFallback { .. }
    ));

    let windows = evaluate_ebpf_probe("windows", None, false, None);
    assert!(matches!(
        windows.mode,
        EbpfProbeMode::UserSpaceFallback { .. }
    ));

    let (mode, events) = stream_ebpf_events(&EbpfEventFilter::default(), 4, 100)
        .expect("stream_ebpf_events should cleanly fall back");
    assert!(events.len() <= 4);
    if !matches!(mode, EbpfProbeMode::CoreEbpfActive) {
        assert!(matches!(mode, EbpfProbeMode::UserSpaceFallback { .. }));
    }
}

#[cfg(unix)]
fn short_socket_tempdir(prefix: &str) -> tempfile::TempDir {
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let p = std::path::Path::new(&runtime_dir);
        if p.as_os_str().len() <= 64
            && p.is_dir()
            && let Ok(td) = tempfile::Builder::new().prefix(prefix).tempdir_in(p)
        {
            return td;
        }
    }
    if let Ok(td) = tempfile::Builder::new().prefix(prefix).tempdir_in("/tmp") {
        return td;
    }
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .expect("short socket tempdir")
}

#[cfg(unix)]
#[tokio::test]
async fn live_unix_server_enforces_bounds_peer_auth_and_symlink_dir_rejection() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream as StdUnixStream;

    let tmp = short_socket_tempdir("bh-chal-");
    let sock_dir = tmp.path().join("sdir");
    let sock_path = sock_dir.join("h.sock");
    let uid = nix::unistd::geteuid().as_raw();

    let mut server = HelperServer::bind(HelperServerConfig {
        socket_path: sock_path.clone(),
        allowed_uid: uid,
        allowed_sid: None,
    })
    .await
    .expect("bind helper");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(async move { server.run_until_shutdown(shutdown_rx).await });

    let client = HelperClient::new(&sock_path);

    // 1. Live array & parameter bounds
    for bad_req in [
        HelperRequest::StreamEbpfEvents {
            filter: EbpfEventFilter {
                pids: vec![1; MAX_LOCK_TARGET_PATHS + 1],
                kinds: Vec::new(),
            },
            max_events: 16,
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
        HelperRequest::InspectSystemLocks {
            target_paths: Vec::new(),
        },
        HelperRequest::InspectSystemLocks {
            target_paths: vec![PathBuf::from("/tmp"); MAX_LOCK_TARGET_PATHS + 1],
        },
        HelperRequest::ReadPrivilegedSensors {
            device_paths: vec![PathBuf::from("/sys"); MAX_LOCK_TARGET_PATHS + 1],
        },
    ] {
        let resp = client.call(&bad_req).await.expect("call bounds");
        assert!(
            matches!(
                resp,
                HelperResponse::Rejected {
                    code: HelperRejectCode::BoundsExceeded,
                    ..
                }
            ),
            "expected BoundsExceeded, got {resp:?}"
        );
    }

    // 2. Live invalid signal / unknown fields over socket
    for raw in [
        r#"{"op":"SendSignal","pid":1,"signal":"SIGKILL"}"#,
        r#"{"op":"SendSignal","pid":1,"signal":"SIGSTOP"}"#,
        r#"{"op":"Ping","extra":1}"#,
    ] {
        let resp = client.send_raw_json(raw).await.expect("send raw");
        assert!(
            matches!(
                resp,
                HelperResponse::Rejected {
                    code: HelperRejectCode::OutOfScopeRpc,
                    ..
                }
            ),
            "expected OutOfScopeRpc for {raw}, got {resp:?}"
        );
    }

    // 3. Live negative nice & PID <= 1 rejected over socket
    let neg_resp = client
        .call(&HelperRequest::AdjustPrioritySafe {
            pid: std::process::id(),
            start_time_secs: 1,
            cpu_nice: -5,
            io_class: SafeIoPriority::Unchanged,
        })
        .await
        .expect("call negative nice");
    assert!(matches!(
        neg_resp,
        HelperResponse::Rejected {
            code: HelperRejectCode::InvalidNiceValue,
            ..
        }
    ));

    let pid1_resp = client
        .call(&HelperRequest::AdjustPrioritySafe {
            pid: 1,
            start_time_secs: 1,
            cpu_nice: 10,
            io_class: SafeIoPriority::Unchanged,
        })
        .await
        .expect("call pid 1");
    assert!(matches!(
        pid1_resp,
        HelperResponse::Rejected {
            code: HelperRejectCode::ProtectedProcess,
            ..
        }
    ));

    // 4. Live oversize (> 4 MiB) payload rejected over Unix socket
    {
        let std_stream = StdUnixStream::connect(&sock_path).expect("raw unix connect");
        std_stream.set_nonblocking(true).expect("set nonblocking");
        let mut async_stream = tokio::net::UnixStream::from_std(std_stream).expect("tokio stream");
        let big = vec![b'x'; MAX_HELPER_FRAME_BYTES + 128];
        drop(async_stream.write_all(&big).await);
        drop(async_stream.flush().await);
        let mut reader = BufReader::new(async_stream);
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .await
            .expect("read bounds response");
        let resp: HelperResponse = serde_json::from_str(&resp_line).expect("parse BoundsExceeded");
        assert!(matches!(
            resp,
            HelperResponse::Rejected {
                code: HelperRejectCode::BoundsExceeded,
                ..
            }
        ));
    }

    // 5. Client rejects insecure socket directory (0o755) and symlink socket
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o755))
        .expect("chmod 755 dir");
    assert!(client.ping().await.is_err(), "must reject 0o755 socket dir");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
        .expect("restore 700 dir");

    let link_sock = sock_dir.join("sym.sock");
    std::os::unix::fs::symlink(&sock_path, &link_sock).expect("symlink socket");
    let link_client = HelperClient::new(&link_sock);
    assert!(
        link_client.ping().await.is_err(),
        "must reject symlink socket"
    );

    // 6. Socket override validation rejects control chars and relative paths
    assert!(validate_helper_socket_override("/tmp/ok\n.sock").is_err());
    assert!(validate_helper_socket_override("rel.sock").is_err());

    if shutdown_tx.send(true).is_err() {
        // Receiver already closed
    }
    drop(srv_handle.await);
}
