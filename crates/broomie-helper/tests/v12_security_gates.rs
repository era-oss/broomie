use std::path::PathBuf;

use broomie_helper::EbpfProbeMode;
use broomie_helper::ebpf::{
    BPF_JA, BpfInsn, EbpfBytecodeVerifier, default_core_hook_descriptors, evaluate_ebpf_probe,
    kernel_supports_core_ebpf, parse_cap_eff_from_proc_status, parse_kernel_release,
    probe_ebpf_support, stream_ebpf_events,
};
use broomie_helper::peer_auth::{build_helper_pipe_sddl, validate_helper_socket_override};
use broomie_helper::priority::{PriorityTargetContext, validate_priority_request};
#[cfg(unix)]
use broomie_helper::protocol::SafeIoPriority;
use broomie_helper::protocol::{
    EbpfEventFilter, HELPER_PROTOCOL_VERSION, HelperRejectCode, HelperRequest, HelperResponse,
    MAX_EBPF_EVENTS_PER_CALL, MAX_EBPF_TIMEOUT_MS, MAX_HELPER_FRAME_BYTES, MAX_LOCK_TARGET_PATHS,
    parse_helper_request_frame,
};
use broomie_helper::server::serve_stream_with_verified_uid;
use broomie_helper::templates::{
    render_macos_sm_app_service_plan, render_systemd_unit, render_windows_service_install_plan,
};
#[cfg(unix)]
use broomie_helper::{HelperClient, HelperServer, HelperServerConfig};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::sync::watch;

fn sample_valid_btf_header() -> Vec<u8> {
    let mut buf = vec![0u8; 24];
    buf[0..2].copy_from_slice(&0xEB9Fu16.to_le_bytes());
    buf[2] = 1;
    buf[4..8].copy_from_slice(&24u32.to_le_bytes());
    buf
}

#[test]
fn protocol_constants_and_out_of_scope_rpc_rejection() {
    assert_eq!(HELPER_PROTOCOL_VERSION, 1);
    assert_eq!(MAX_HELPER_FRAME_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_EBPF_EVENTS_PER_CALL, 4096);
    assert_eq!(MAX_EBPF_TIMEOUT_MS, 30_000);
    assert_eq!(MAX_LOCK_TARGET_PATHS, 256);

    for bad_op in [
        r#"{"op":"DeleteFile","path":"/tmp/x"}"#,
        r#"{"op":"ShredFile","path":"/etc/passwd"}"#,
        r#"{"op":"ExecShell","cmd":"rm -rf /"}"#,
        r#"{"op":"RunCommand","args":["id"]}"#,
        r#"{"op":"Ping","unexpected_extra_field":123}"#,
        r#"{"op":"InspectSystemLocks","target_paths":["/tmp"],"unexpected_extra_field":123}"#,
        r#"{"not_op":"Ping"}"#,
    ] {
        let err = parse_helper_request_frame(bad_op)
            .expect_err("out-of-scope or unknown-field RPC must fail");
        assert_eq!(
            err.0,
            HelperRejectCode::OutOfScopeRpc,
            "expected OutOfScopeRpc for payload: {bad_op}"
        );
    }
}

#[test]
fn protocol_enforces_hard_input_bounds() {
    let over_events = HelperRequest::StreamEbpfEvents {
        filter: EbpfEventFilter::default(),
        max_events: MAX_EBPF_EVENTS_PER_CALL + 1,
        timeout_ms: 1000,
    };
    assert_eq!(
        over_events
            .validate_bounds()
            .expect_err("max_events > 4096")
            .0,
        HelperRejectCode::BoundsExceeded
    );

    let zero_events = HelperRequest::StreamEbpfEvents {
        filter: EbpfEventFilter::default(),
        max_events: 0,
        timeout_ms: 1000,
    };
    assert_eq!(
        zero_events
            .validate_bounds()
            .expect_err("max_events == 0")
            .0,
        HelperRejectCode::BoundsExceeded
    );

    let over_timeout = HelperRequest::StreamEbpfEvents {
        filter: EbpfEventFilter::default(),
        max_events: 16,
        timeout_ms: MAX_EBPF_TIMEOUT_MS + 1,
    };
    assert_eq!(
        over_timeout
            .validate_bounds()
            .expect_err("timeout_ms > 30_000")
            .0,
        HelperRejectCode::BoundsExceeded
    );

    let empty_locks = HelperRequest::InspectSystemLocks {
        target_paths: Vec::new(),
    };
    assert_eq!(
        empty_locks
            .validate_bounds()
            .expect_err("empty target_paths")
            .0,
        HelperRejectCode::BoundsExceeded
    );

    let too_many_locks = HelperRequest::InspectSystemLocks {
        target_paths: vec![PathBuf::from("/tmp"); MAX_LOCK_TARGET_PATHS + 1],
    };
    assert_eq!(
        too_many_locks
            .validate_bounds()
            .expect_err("target_paths > 256")
            .0,
        HelperRejectCode::BoundsExceeded
    );

    let too_many_sensors = HelperRequest::ReadPrivilegedSensors {
        device_paths: vec![PathBuf::from("/sys/class/hwmon"); MAX_LOCK_TARGET_PATHS + 1],
    };
    assert_eq!(
        too_many_sensors
            .validate_bounds()
            .expect_err("device_paths > 256")
            .0,
        HelperRejectCode::BoundsExceeded
    );
}

#[test]
fn priority_guardrails_reject_protected_cross_uid_boosts_and_pid_reuse() {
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

    // Valid lowering (5 -> 10) for same UID and matching start_time_secs succeeds.
    assert!(
        validate_priority_request(&base_ctx, 4242, 1_700_000_000, 10, 1000).is_ok(),
        "valid same-UID priority lowering should pass"
    );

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

    // Negative nice or > 19 rejected.
    for bad_nice in [-1, -20, 20, 127] {
        assert_eq!(
            validate_priority_request(&base_ctx, 4242, 1_700_000_000, bad_nice, 1000)
                .expect_err("invalid nice")
                .0,
            HelperRejectCode::InvalidNiceValue
        );
    }

    // Priority boost (requested 4 < current 5) rejected.
    assert_eq!(
        validate_priority_request(&base_ctx, 4242, 1_700_000_000, 4, 1000)
            .expect_err("priority boost must be denied")
            .0,
        HelperRejectCode::InvalidNiceValue
    );

    // Cross-UID denied for non-root peer.
    assert_eq!(
        validate_priority_request(&base_ctx, 4242, 1_700_000_000, 10, 1001)
            .expect_err("cross-UID must be denied")
            .0,
        HelperRejectCode::CrossUidDenied
    );
    // Root peer (uid 0) allowed when target is non-protected.
    assert!(validate_priority_request(&base_ctx, 4242, 1_700_000_000, 10, 0).is_ok());

    // PID reuse mismatch rejected.
    assert_eq!(
        validate_priority_request(&base_ctx, 4242, 1_700_000_999, 10, 1000)
            .expect_err("start_time_secs mismatch")
            .0,
        HelperRejectCode::PidReuseMismatch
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

    // Protected audio, compositor, init, and self/helper names rejected.
    for protected_name in [
        "pipewire",
        "pulseaudio",
        "jackd",
        "wireplumber",
        "coreaudiod",
        "audiodg.exe",
        "sway",
        "Hyprland",
        "kwin_wayland",
        "gnome-shell",
        "WindowServer",
        "dwm.exe",
        "csrss.exe",
        "systemd",
        "launchd",
        "broomie",
        "broomie-helper",
        "kworker/u8:1",
    ] {
        let mut p_ctx = base_ctx.clone();
        p_ctx.name = protected_name.to_string();
        assert_eq!(
            validate_priority_request(&p_ctx, 4242, 1_700_000_000, 10, 1000)
                .expect_err("protected process name")
                .0,
            HelperRejectCode::ProtectedProcess,
            "{protected_name} must be protected"
        );
    }
}

#[test]
fn ebpf_probe_bytecode_verifier_and_clean_userspace_fallback() {
    assert_eq!(parse_kernel_release("6.12.1-arch1-1"), Some((6, 12)));
    assert_eq!(parse_kernel_release("5.8.0"), Some((5, 8)));
    assert!(!kernel_supports_core_ebpf(5, 7));
    assert!(kernel_supports_core_ebpf(5, 8));
    assert!(kernel_supports_core_ebpf(6, 1));

    let unpriv_status = "Name:\tbroomie\nCapEff:\t0000000000000000\n";
    assert_eq!(parse_cap_eff_from_proc_status(unpriv_status), Some(0));

    let unpriv = evaluate_ebpf_probe("linux", Some("6.12.0"), true, Some(0));
    assert!(matches!(
        unpriv.mode,
        EbpfProbeMode::UserSpaceFallback { .. }
    ));

    let no_btf = evaluate_ebpf_probe(
        "linux",
        Some("6.12.0"),
        false,
        Some((1u64 << 38) | (1u64 << 39)),
    );
    assert!(matches!(
        no_btf.mode,
        EbpfProbeMode::UserSpaceFallback { .. }
    ));

    let old_kernel = evaluate_ebpf_probe(
        "linux",
        Some("5.4.100"),
        true,
        Some((1u64 << 38) | (1u64 << 39)),
    );
    assert!(matches!(
        old_kernel.mode,
        EbpfProbeMode::UserSpaceFallback { .. }
    ));

    let macos = evaluate_ebpf_probe("macos", None, false, None);
    assert!(matches!(
        macos.mode,
        EbpfProbeMode::UserSpaceFallback { .. }
    ));

    let active = evaluate_ebpf_probe(
        "linux",
        Some("6.12.0"),
        true,
        Some((1u64 << 38) | (1u64 << 39)),
    );
    assert_eq!(active.mode, EbpfProbeMode::CoreEbpfActive);

    // Bytecode verifier accepts all default descriptors and valid BTF headers.
    for desc in default_core_hook_descriptors() {
        EbpfBytecodeVerifier::verify_instructions(&desc.insns)
            .expect("default CO-RE descriptor must verify");
    }
    let btf = sample_valid_btf_header();
    EbpfBytecodeVerifier::verify_btf_header(&btf).expect("valid BTF header");
    assert!(EbpfBytecodeVerifier::verify_btf_header(b"bad").is_err());

    // Bytecode verifier rejects unsafe programs.
    assert!(EbpfBytecodeVerifier::verify_instructions(&[]).is_err());
    assert!(EbpfBytecodeVerifier::verify_instructions(&[BpfInsn::mov64_imm(0, 0)]).is_err());
    assert!(
        EbpfBytecodeVerifier::verify_instructions(&[BpfInsn::mov64_imm(10, 0), BpfInsn::exit()])
            .is_err()
    );
    assert!(
        EbpfBytecodeVerifier::verify_instructions(&[BpfInsn::mov64_imm(11, 0), BpfInsn::exit()])
            .is_err()
    );
    assert!(
        EbpfBytecodeVerifier::verify_instructions(&[
            BpfInsn {
                code: BPF_JA,
                dst_src: 0,
                off: 99,
                imm: 0,
            },
            BpfInsn::exit(),
        ])
        .is_err()
    );

    // Local probe + event streaming always succeeds cleanly (falling back when unprivileged).
    let _report = probe_ebpf_support();
    let (mode, events) =
        stream_ebpf_events(&EbpfEventFilter::default(), 8, 500).expect("stream_ebpf_events");
    assert!(events.len() <= 8);
    if !matches!(mode, EbpfProbeMode::CoreEbpfActive) {
        assert!(matches!(mode, EbpfProbeMode::UserSpaceFallback { .. }));
    }
}

#[test]
fn windows_sddl_and_os_service_templates_are_hardened() {
    let sddl = build_helper_pipe_sddl("S-1-5-21-12345-67890-11111-1001").expect("valid SID");
    assert!(!sddl.contains("O:"));
    assert!(sddl.contains("(A;;GA;;;SY)"));
    assert!(sddl.contains("(A;;GA;;;LS)"));
    assert!(sddl.contains("(A;;GA;;;S-1-5-21-12345-67890-11111-1001)"));
    assert!(!sddl.contains(";;;WD"));
    assert!(build_helper_pipe_sddl("S-1-5-21-1)(A;;GA;;;WD").is_err());
    assert!(build_helper_pipe_sddl("invalid-sid").is_err());

    let unit = render_systemd_unit(std::path::Path::new("/usr/local/bin/broomie-helper"), 1000);
    assert!(unit.contains("\nUser=1000\n"));
    assert!(
        unit.contains("AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_SYS_NICE CAP_DAC_READ_SEARCH")
    );
    assert!(
        unit.contains("CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_NICE CAP_DAC_READ_SEARCH")
    );
    assert!(unit.contains("NoNewPrivileges=yes"));
    assert!(unit.contains("ProtectSystem=strict"));
    assert!(unit.contains("ProtectHome=read-only"));
    assert!(unit.contains("PrivateTmp=yes"));
    assert!(unit.contains("ProtectKernelLogs=yes"));
    assert!(!unit.contains("CAP_SYS_ADMIN"));

    let mac_plan = render_macos_sm_app_service_plan(
        std::path::Path::new("/Applications/Broomie.app/Contents/MacOS/broomie-helper"),
        501,
    );
    assert_eq!(mac_plan.socket_path, "/var/run/broomie-helper/helper.sock");
    assert!(mac_plan.launchd_plist.contains("<key>Label</key>"));
    assert!(mac_plan.launchd_plist.contains("dev.broomie.helper"));
    assert!(
        mac_plan
            .launchd_plist
            .contains("<key>AssociatedBundleIdentifiers</key>")
    );
    assert!(mac_plan.launchd_plist.contains("dev.broomie.app"));
    assert!(
        mac_plan
            .launchd_plist
            .contains("/var/run/broomie-helper/helper.sock")
    );
    assert!(
        mac_plan
            .launchd_plist
            .contains("<key>RunAtLoad</key>\n    <true/>")
    );

    let win_plan = render_windows_service_install_plan(
        std::path::Path::new(r"C:\Program Files\Broomie\broomie-helper.exe"),
        "S-1-5-21-100-200-300-1001",
    )
    .expect("valid windows service plan");
    assert_eq!(win_plan.service_name, "BroomieHelper");
    assert!(win_plan.pipe_sddl.contains("S-1-5-21-100-200-300-1001"));
    assert!(win_plan.pipe_sddl.contains("(A;;GA;;;LS)"));
    assert!(!win_plan.pipe_sddl.contains("O:"));
    assert_eq!(win_plan.service_account, r"NT AUTHORITY\LocalService");
    assert_eq!(win_plan.sc_create_args[0], "create");
    assert_eq!(win_plan.sc_create_args[2], "binPath=");
    assert!(win_plan.sc_create_args[3].contains("broomie-helper.exe"));
    assert_eq!(win_plan.sc_create_args[4], "start=");
    assert_eq!(win_plan.sc_create_args[5], "demand");
    assert_eq!(win_plan.sc_create_args[6], "obj=");
    assert_eq!(win_plan.sc_create_args[7], r"NT AUTHORITY\LocalService");
}

#[test]
fn socket_override_validation_rejects_unsafe_paths() {
    assert!(validate_helper_socket_override("").is_err());
    assert!(validate_helper_socket_override("bad\0path").is_err());

    #[cfg(unix)]
    {
        assert!(validate_helper_socket_override("relative/helper.sock").is_err());
        assert!(validate_helper_socket_override("/tmp/../etc/helper.sock").is_err());
        let too_long = format!("/tmp/{}/helper.sock", "a".repeat(100));
        assert!(validate_helper_socket_override(&too_long).is_err());
        assert!(validate_helper_socket_override("/tmp/broomie-helper-test.sock").is_ok());
    }
}

#[tokio::test]
async fn server_rejects_unauthorized_peer_before_parsing_frames() {
    let (mut client_side, server_side) = tokio::io::duplex(4096);
    // Inject invalid JSON that would trigger OutOfScopeRpc if parsed — unauthorized peer check
    // MUST short-circuit before reading/parsing any byte!
    client_side
        .write_all(b"{{{not-valid-json-never-parsed\n")
        .await
        .expect("write poisoned frame");

    let srv_res = serve_stream_with_verified_uid(server_side, 2000, 1000).await;
    assert!(srv_res.is_err(), "mismatched peer UID must fail");

    let mut reader = BufReader::new(client_side);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("read response");
    let resp: HelperResponse = serde_json::from_str(&line).expect("parse Rejected response");
    match resp {
        HelperResponse::Rejected { code, .. } => {
            assert_eq!(code, HelperRejectCode::UnauthorizedPeer);
        }
        other => panic!("expected UnauthorizedPeer rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn server_rejects_oversized_frame_over_4_mib() {
    let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
    let server_task =
        tokio::spawn(async move { serve_stream_with_verified_uid(server_side, 1000, 1000).await });

    // Write 4 MiB + 64 bytes without newline so read_bounded_frame hits the cap.
    let chunk = vec![b'a'; 64 * 1024];
    let mut written = 0usize;
    while written <= MAX_HELPER_FRAME_BYTES + 64 {
        if client_side.write_all(&chunk).await.is_err() {
            break;
        }
        written += chunk.len();
    }
    drop(client_side.shutdown().await);

    let res = server_task.await.expect("server task join");
    assert!(res.is_err(), "oversized frame (>4 MiB) must be rejected");
}

#[cfg(unix)]
#[allow(clippy::expect_used)]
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
async fn live_unix_server_client_security_and_priority_gates() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = short_socket_tempdir("bh-");
    let sock_dir = tmp.path().join("d");
    let sock_path = sock_dir.join("h.sock");
    let file_tmp = tempfile::tempdir().expect("tempdir");
    let target_file = file_tmp.path().join("locked.txt");
    std::fs::write(&target_file, b"hello").expect("write target file");

    let uid = nix::unistd::geteuid().as_raw();
    let cfg = HelperServerConfig {
        socket_path: sock_path.clone(),
        allowed_uid: uid,
        allowed_sid: None,
    };
    let mut server = HelperServer::bind(cfg).await.expect("bind helper server");

    // Verify 0o700 dir and 0o600 socket permissions.
    let dir_mode = std::fs::symlink_metadata(&sock_dir)
        .expect("dir meta")
        .permissions()
        .mode()
        & 0o777;
    let sock_mode = std::fs::symlink_metadata(&sock_path)
        .expect("sock meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(sock_mode, 0o600);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_handle = tokio::spawn(async move {
        server
            .run_until_shutdown(shutdown_rx)
            .await
            .expect("server should shut down cleanly");
    });

    let client = HelperClient::new(&sock_path);
    let (ver, caps) = client.ping().await.expect("ping");
    assert_eq!(ver, HELPER_PROTOCOL_VERSION);
    assert!(!caps.platform.is_empty());

    // Out-of-scope RPC over live Unix socket returns OutOfScopeRpc.
    let bad_resp = client
        .send_raw_json(r#"{"op":"DeleteFile","path":"/tmp/x"}"#)
        .await
        .expect("send out-of-scope json");
    assert!(matches!(
        bad_resp,
        HelperResponse::Rejected {
            code: HelperRejectCode::OutOfScopeRpc,
            ..
        }
    ));

    // Bounds exceeded over live Unix socket returns BoundsExceeded.
    let bounds_resp = client
        .call(&HelperRequest::StreamEbpfEvents {
            filter: EbpfEventFilter::default(),
            max_events: 9999,
            timeout_ms: 100,
        })
        .await
        .expect("send over-bounds request");
    assert!(matches!(
        bounds_resp,
        HelperResponse::Rejected {
            code: HelperRejectCode::BoundsExceeded,
            ..
        }
    ));

    // ReadPrivilegedSensors rejects non-/sys /non-/dev paths with InvalidPath.
    let bad_sensor = client
        .call(&HelperRequest::ReadPrivilegedSensors {
            device_paths: vec![target_file.clone()],
        })
        .await
        .expect("send non-sysfs sensor path");
    assert!(matches!(
        bad_sensor,
        HelperResponse::Rejected {
            code: HelperRejectCode::InvalidPath,
            ..
        }
    ));

    // InspectSystemLocks succeeds cleanly on canonical target file.
    let _locks = client
        .inspect_system_locks(vec![target_file.clone()])
        .await
        .expect("inspect_system_locks");

    // StreamEbpfEvents succeeds cleanly (with fallback when unprivileged).
    let (_mode, events) = client
        .stream_ebpf_events(EbpfEventFilter::default(), 16, 200)
        .await
        .expect("stream_ebpf_events");
    assert!(events.len() <= 16);

    // Live AdjustPrioritySafe test on a real spawned child process.
    let mut child = std::process::Command::new("sleep")
        .arg("10")
        .spawn()
        .expect("spawn sleep");
    let child_pid = child.id();
    let backend = broomie_platform::SysProcessBackend::new();
    let child_info = broomie_platform::ProcessInspector::inspect_process_light(&backend, child_pid)
        .expect("inspect child")
        .expect("child exists");

    // Mismatched start_time_secs -> PidReuseMismatch.
    let reuse_resp = client
        .call(&HelperRequest::AdjustPrioritySafe {
            pid: child_pid,
            start_time_secs: child_info.start_time_secs.saturating_add(42),
            cpu_nice: 10,
            io_class: SafeIoPriority::Unchanged,
        })
        .await
        .expect("adjust with wrong start_time_secs");
    assert!(matches!(
        reuse_resp,
        HelperResponse::Rejected {
            code: HelperRejectCode::PidReuseMismatch,
            ..
        }
    ));

    // Valid lowering (0 -> 10) succeeds.
    let (applied_nice, _) = client
        .adjust_priority_safe(
            child_pid,
            child_info.start_time_secs,
            10,
            SafeIoPriority::BestEffortLow,
        )
        .await
        .expect("lower child nice to 10");
    assert_eq!(applied_nice, 10);

    // Subsequent priority boost (10 -> 5) is rejected with InvalidNiceValue!
    let boost_resp = client
        .call(&HelperRequest::AdjustPrioritySafe {
            pid: child_pid,
            start_time_secs: child_info.start_time_secs,
            cpu_nice: 5,
            io_class: SafeIoPriority::Unchanged,
        })
        .await
        .expect("attempt priority boost");
    assert!(matches!(
        boost_resp,
        HelperResponse::Rejected {
            code: HelperRejectCode::InvalidNiceValue,
            ..
        }
    ));

    drop(child.kill());
    drop(child.wait());

    // Insecure socket permissions (0o666) must be rejected by HelperClient.
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o666))
        .expect("chmod 0o666");
    let insecure_err = client
        .ping()
        .await
        .expect_err("client must refuse 0o666 socket");
    assert!(matches!(
        insecure_err,
        broomie_helper::HelperError::UnauthorizedPeer(_)
    ));

    if shutdown_tx.send(true).is_err() {
        // Receiver already exited.
    }
    drop(server_handle.await);
}

#[test]
fn helper_locks_canonical_validation_prefix_matching_and_parsers() {
    #[cfg(target_os = "linux")]
    use broomie_helper::locks::inspect_system_locks;
    use broomie_helper::locks::{
        parse_lsof_lock_output, parse_proc_locks_line, path_matches_canonical_targets,
        validate_lock_target_paths,
    };
    use broomie_helper::protocol::LockAccessMode;

    // Validation rejects relative, .., NUL, and nonexistent paths.
    assert_eq!(
        validate_lock_target_paths(&[PathBuf::from("relative/path")])
            .expect_err("relative")
            .0,
        HelperRejectCode::InvalidPath
    );
    assert_eq!(
        validate_lock_target_paths(&[PathBuf::from("/tmp/../etc")])
            .expect_err("parent dir")
            .0,
        HelperRejectCode::InvalidPath
    );
    assert_eq!(
        validate_lock_target_paths(&[PathBuf::from("/tmp/bad\0path")])
            .expect_err("NUL byte")
            .0,
        HelperRejectCode::InvalidPath
    );

    // Component-aware canonical prefix matching (incl. Linux deleted suffix).
    let targets = vec![PathBuf::from("/var/tmp/broomie_dir")];
    assert!(path_matches_canonical_targets(
        &PathBuf::from("/var/tmp/broomie_dir"),
        &targets
    ));
    assert!(path_matches_canonical_targets(
        &PathBuf::from("/var/tmp/broomie_dir/sub/held.db"),
        &targets
    ));
    assert!(path_matches_canonical_targets(
        &PathBuf::from("/var/tmp/broomie_dir/sub/held.db (deleted)"),
        &targets
    ));
    assert!(
        !path_matches_canonical_targets(&PathBuf::from("/var/tmp/broomie_dir_other/x"), &targets),
        "component boundary must prevent /var/tmp/broomie_dir from matching /var/tmp/broomie_dir_other"
    );

    // /proc/locks normal & blocked waiter lines (keyed by (pid, dev, inode)).
    let dev_08_01 = broomie_helper::locks::parse_hex_major_minor_dev("08:01").expect("08:01");
    let dev_08_02 = broomie_helper::locks::parse_hex_major_minor_dev("08:02").expect("08:02");
    assert_ne!(dev_08_01, dev_08_02);
    assert_eq!(
        parse_proc_locks_line("1: POSIX  ADVISORY  WRITE 1234 08:01:567890 0 EOF"),
        Some((1234, dev_08_01, 567890))
    );
    assert_eq!(
        parse_proc_locks_line("2: -> FLOCK  ADVISORY  READ 5678 08:01:998877 0 EOF"),
        Some((5678, dev_08_01, 998877))
    );
    assert_ne!(
        parse_proc_locks_line("1: POSIX  ADVISORY  WRITE 1234 08:01:567890 0 EOF"),
        parse_proc_locks_line("1: POSIX  ADVISORY  WRITE 1234 08:02:567890 0 EOF"),
        "same PID and inode on different devices must not collide"
    );

    // lsof -F pcfanl & pcn parsing.
    let parsed_lsof = parse_lsof_lock_output(
        "p42\ncsqlite3\nf4\nau\nlW\nn/tmp/db.sqlite\nf5\nar\nn/tmp/readme.md\n",
    );
    assert_eq!(parsed_lsof.len(), 2);
    assert_eq!(parsed_lsof[0].mode, LockAccessMode::AdvisoryLock);
    assert_eq!(parsed_lsof[1].mode, LockAccessMode::Read);

    // Live directory prefix match on Linux when an open file resides under a queried directory.
    #[cfg(target_os = "linux")]
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sub = tmp.path().join("nested");
        std::fs::create_dir_all(&sub).expect("mkdir");
        let held = sub.join("active.lock");
        let _fh = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&held)
            .expect("open lock file");

        let locks = inspect_system_locks(&[tmp.path().to_path_buf(), tmp.path().to_path_buf()])
            .expect("inspect directory locks");
        let self_pid = std::process::id();
        assert!(
            locks
                .iter()
                .any(|l| l.pid == self_pid && l.path.ends_with("active.lock")),
            "expected directory prefix match for open child file, got {locks:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn server_handles_concurrent_clients_and_idle_read_timeout() {
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    let tmp = short_socket_tempdir("bh-conc-");
    let sock_dir = tmp.path().join("d");
    let sock_path = sock_dir.join("h.sock");
    let uid = nix::unistd::geteuid().as_raw();

    let mut server = HelperServer::bind(HelperServerConfig {
        socket_path: sock_path.clone(),
        allowed_uid: uid,
        allowed_sid: None,
    })
    .await
    .expect("bind helper")
    .with_idle_read_timeout(Duration::from_millis(120));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_handle = tokio::spawn(async move { server.run_until_shutdown(shutdown_rx).await });

    // Client 1 opens a connection and stays completely idle without sending `\n`.
    let mut idle_client = tokio::net::UnixStream::connect(&sock_path)
        .await
        .expect("connect idle client");

    // Client 2 must be served concurrently without waiting for client 1's timeout.
    let client = HelperClient::new(&sock_path);
    let (ver, _caps) = tokio::time::timeout(Duration::from_secs(2), client.ping())
        .await
        .expect("concurrent ping must not be stalled by idle client")
        .expect("ping ok");
    assert_eq!(ver, HELPER_PROTOCOL_VERSION);

    // Client 1 must hit idle read timeout and observe connection EOF promptly.
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), idle_client.read(&mut buf))
        .await
        .expect("idle connection must close on timeout")
        .expect("read eof");
    assert_eq!(n, 0, "expected clean EOF after idle read timeout");

    shutdown_tx.send(true).ok();
    drop(server_handle.await);
}
