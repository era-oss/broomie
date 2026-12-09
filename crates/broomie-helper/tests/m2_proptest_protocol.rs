use std::io::Cursor;
use std::path::PathBuf;
use std::sync::OnceLock;

use broomie_helper::peer_auth::validate_windows_sid_format;
use broomie_helper::priority::{
    PriorityTargetContext, is_protected_process_name, map_windows_priority_class,
    parse_proc_status_uid, validate_priority_request, validate_windows_sid_match,
};
use broomie_helper::protocol::{
    HelperRejectCode, HelperRequest, MAX_EBPF_EVENTS_PER_CALL, MAX_EBPF_TIMEOUT_MS,
    MAX_LOCK_TARGET_PATHS, parse_helper_request_frame, read_bounded_frame,
};
use broomie_helper::{build_helper_pipe_sddl, validate_helper_socket_override};
use proptest::prelude::*;
use proptest::test_runner::Config as ProptestConfig;
use serde_json::json;
use tokio::io::BufReader;
use tokio::runtime::Runtime;

fn fast_config() -> ProptestConfig {
    ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            panic!("failed to build tokio current_thread runtime for helper proptest");
        };
        rt
    })
}

proptest! {
    #![proptest_config(fast_config())]

    #[test]
    fn arbitrary_bytes_never_panic_helper_frame_sid_or_endpoint_parsers(
        data in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        runtime().block_on(async {
            let mut reader = BufReader::new(Cursor::new(&data));
            drop(read_bounded_frame(&mut reader).await);
        });

        if let Ok(text) = std::str::from_utf8(&data) {
            drop(parse_helper_request_frame(text));
            drop(validate_windows_sid_format(text));
            drop(build_helper_pipe_sddl(text));
            drop(validate_helper_socket_override(text));
            let _ = is_protected_process_name(text, None);
            let _ = parse_proc_status_uid(text);
        }
    }

    #[test]
    fn valid_windows_sids_accepted_and_sddl_omits_owner_clause(
        authority in 0u64..16u64,
        subs in prop::collection::vec(0u32..100_000u32, 1..=8),
    ) {
        let sub_str: Vec<String> = subs.iter().map(u32::to_string).collect();
        let sid = format!("S-1-{authority}-{}", sub_str.join("-"));
        prop_assert!(validate_windows_sid_format(&sid).is_ok(), "valid SID `{sid}` failed");

        let sddl = build_helper_pipe_sddl(&sid);
        prop_assert!(sddl.is_ok());
        if let Ok(s) = sddl {
            let expected_ace = format!("(A;;GA;;;{sid})");
            prop_assert!(!s.contains("O:"), "SDDL must omit O: owner clause so LocalService can create pipe: {s}");
            prop_assert!(s.contains(&expected_ace));
            prop_assert!(s.contains("(A;;GA;;;SY)(A;;GA;;;LS)"));
        }
    }

    #[test]
    fn malformed_or_injected_sids_are_always_rejected(
        base_sub in 100u32..9999u32,
        bad_suffix in prop::sample::select(vec![
            ";whoami",
            " & calc.exe",
            "\"--foo",
            "\n",
            "\t",
            "(A;;GA;;;WD)",
            "-",
            "-abc",
        ]),
    ) {
        let injected = format!("S-1-5-21-{base_sub}{bad_suffix}");
        prop_assert!(validate_windows_sid_format(&injected).is_err());
        prop_assert!(build_helper_pipe_sddl(&injected).is_err());
        prop_assert!(validate_windows_sid_match(&injected, "S-1-5-18").is_err());
    }

    #[test]
    fn helper_request_frame_rejects_unknown_ops_extra_fields_and_oob_bounds(
        unknown_op in "[A-Za-z]{3,16}",
        extra_key in "[a-z_]{3,12}",
        max_events in 0usize..=(MAX_EBPF_EVENTS_PER_CALL + 64),
        timeout_ms in 0u64..=(MAX_EBPF_TIMEOUT_MS + 1000),
        path_count in 0usize..=(MAX_LOCK_TARGET_PATHS + 8),
    ) {
        prop_assume!(
            !matches!(
                unknown_op.as_str(),
                "Ping"
                    | "StreamEbpfEvents"
                    | "InspectSystemLocks"
                    | "AdjustPrioritySafe"
                    | "ReadPrivilegedSensors"
            )
        );
        let bad_op_json = json!({ "op": unknown_op }).to_string();
        let err = parse_helper_request_frame(&bad_op_json);
        prop_assert!(matches!(err, Err((HelperRejectCode::OutOfScopeRpc, _))));

        let extra_ping = json!({ "op": "Ping", extra_key: 1 }).to_string();
        let extra_err = parse_helper_request_frame(&extra_ping);
        prop_assert!(matches!(extra_err, Err((HelperRejectCode::OutOfScopeRpc, _))));

        let stream_req = HelperRequest::StreamEbpfEvents {
            filter: Default::default(),
            max_events,
            timeout_ms,
        };
        let stream_ok = (1..=MAX_EBPF_EVENTS_PER_CALL).contains(&max_events)
            && timeout_ms <= MAX_EBPF_TIMEOUT_MS;
        prop_assert_eq!(stream_req.validate_bounds().is_ok(), stream_ok);

        let locks_req = HelperRequest::InspectSystemLocks {
            target_paths: vec![PathBuf::from("/tmp/x"); path_count],
        };
        let locks_ok = (1..=MAX_LOCK_TARGET_PATHS).contains(&path_count);
        prop_assert_eq!(locks_req.validate_bounds().is_ok(), locks_ok);
    }

    #[test]
    fn priority_guardrails_never_allow_boost_cross_uid_or_pid_reuse(
        req_pid in 0u32..50_000u32,
        req_start in 0u64..100_000u64,
        live_start in 1u64..100_000u64,
        cpu_nice in -20i8..=30i8,
        current_nice in -20i8..=19i8,
        peer_uid in 0u32..2000u32,
        target_uid in 0u32..2000u32,
        is_rt in any::<bool>(),
        is_protected in any::<bool>(),
    ) {
        let ctx = PriorityTargetContext {
            pid: req_pid,
            ppid: Some(1000),
            name: "worker-task".to_string(),
            start_time_secs: live_start,
            target_uid,
            current_nice,
            is_realtime_scheduler: is_rt,
            is_protected_ancestor_or_self: is_protected,
            is_critical_session: false,
        };

        let res = validate_priority_request(&ctx, req_pid, req_start, cpu_nice, peer_uid);
        let should_succeed = req_pid > 1
            && (0..=19).contains(&cpu_nice)
            && !is_protected
            && !is_rt
            && (peer_uid == 0 || target_uid == peer_uid)
            && req_start != 0
            && req_start == live_start
            && cpu_nice >= current_nice;
        prop_assert_eq!(res.is_ok(), should_succeed);

        // Zero GetPriorityClass must always return an error.
        prop_assert!(map_windows_priority_class(0).is_err());
    }
}
