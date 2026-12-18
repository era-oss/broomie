#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use broomie_core::{
    AgentBurnSnapshot, BroomieConfig, BurnThreshold, ClientKind, CoreBackend, CoreCommand,
    CoreEvent, DaemonEndpoint, DaemonEvent, DaemonServer, DaemonServerConfig, DaemonTopic,
    RealCoreBackend, connect_existing,
};
use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn test_backend(tmp: &TempDir) -> Arc<RealCoreBackend> {
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "pubsub-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    Arc::new(
        RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
            .expect("backend"),
    )
}

fn test_endpoint(tmp: &TempDir, name: &str) -> DaemonEndpoint {
    #[cfg(unix)]
    {
        let sock_dir = tmp.path().join("sock");
        broomie_core::ensure_secure_socket_dir(&sock_dir).expect("secure sock dir");
        DaemonEndpoint {
            socket_path: sock_dir.join(format!("{name}.sock")),
            lock_path: sock_dir.join(format!("{name}.lock")),
        }
    }
    #[cfg(windows)]
    {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        DaemonEndpoint {
            socket_path: std::path::PathBuf::from(format!(
                r"\\.\pipe\broomie-pubsub-test-{name}-{}-{suffix}",
                std::process::id()
            )),
            lock_path: tmp.path().join(format!("{name}.lock")),
        }
    }
}

#[tokio::test]
async fn pubsub_push_delivery_topic_filtering_and_unsubscribe() {
    let tmp = TempDir::new().expect("tempdir");
    let endpoint = test_endpoint(&tmp, "filter");
    let backend = test_backend(&tmp);
    let shutdown = CancellationToken::new();

    let server = DaemonServer::bind_with_options(
        DaemonServerConfig {
            endpoint: endpoint.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        },
        backend,
        None,
        shutdown.clone(),
    )
    .await
    .expect("bind daemon");
    let bus = server.event_bus();
    let srv_task = tokio::spawn(async move { server.serve().await });

    let client_a = connect_existing(&endpoint, ClientKind::Gui)
        .await
        .expect("connect A")
        .expect("daemon A");
    let client_b = connect_existing(&endpoint, ClientKind::Gui)
        .await
        .expect("connect B")
        .expect("daemon B");

    let mut rx_a = client_a
        .subscribe_events(vec![
            DaemonTopic::SentinelAppTrashed,
            DaemonTopic::AgentBurnUpdate,
        ])
        .await
        .expect("subscribe A");
    let mut rx_b = client_b
        .subscribe_events(vec![
            DaemonTopic::TriggerAlert,
            DaemonTopic::SmartHealthTransition,
            DaemonTopic::PendingSafeUpdates,
            DaemonTopic::ResourceTick,
        ])
        .await
        .expect("subscribe B");

    assert_eq!(bus.subscriber_count(DaemonTopic::SentinelAppTrashed), 1);
    assert_eq!(bus.subscriber_count(DaemonTopic::AgentBurnUpdate), 1);
    assert_eq!(bus.subscriber_count(DaemonTopic::TriggerAlert), 1);
    assert_eq!(bus.subscriber_count(DaemonTopic::PendingSafeUpdates), 1);

    let burn = AgentBurnSnapshot::from_window(2, 5, 145_000, 17.0, 3.4, 20.0);
    assert_eq!(burn.threshold, BurnThreshold::Warn80);

    bus.publish(DaemonEvent::SentinelAppTrashed {
        app_name: "Slack".to_string(),
        trigger_path: "/Applications/Slack.app".to_string(),
        remnant_count: 4,
        remnant_bytes: 12_345_678,
        captured_at_ms: 1_700_000_000_000,
    });
    bus.publish(DaemonEvent::AgentBurnUpdate { burn: burn.clone() });
    bus.publish(DaemonEvent::TriggerAlert {
        rule_id: "cpu-hot".to_string(),
        title: "CPU High".to_string(),
        detail: "CPU > 90%".to_string(),
        triggered_at_ms: 1_700_000_001_000,
    });
    bus.publish(DaemonEvent::SmartHealthTransition {
        device: "/dev/nvme0".to_string(),
        model: Some("WD Black".to_string()),
        previous_grade: "healthy".to_string(),
        new_grade: "warning".to_string(),
    });
    bus.publish(DaemonEvent::PendingSafeUpdates {
        count: 3,
        sample_names: vec!["ripgrep".to_string(), "fd".to_string(), "bat".to_string()],
    });
    bus.publish(DaemonEvent::ResourceTick {
        cpu_percent: 42.0,
        mem_used_bytes: 8_000_000_000,
        mem_total_bytes: 16_000_000_000,
        net_rx_bps: 1024.0,
        net_tx_bps: 512.0,
    });

    // Client A receives only SentinelAppTrashed and AgentBurnUpdate.
    let mut a_topics = Vec::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
            .await
            .expect("client A recv timeout")
            .expect("client A recv ok");
        a_topics.push(ev.event.topic());
    }
    assert_eq!(
        a_topics,
        vec![
            DaemonTopic::SentinelAppTrashed,
            DaemonTopic::AgentBurnUpdate
        ]
    );

    // Client B receives its 4 subscribed topics in order (and none of A's).
    let mut b_topics = Vec::new();
    for _ in 0..4 {
        let ev = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("client B recv timeout")
            .expect("client B recv ok");
        b_topics.push(ev.event.topic());
    }
    assert_eq!(
        b_topics,
        vec![
            DaemonTopic::TriggerAlert,
            DaemonTopic::SmartHealthTransition,
            DaemonTopic::PendingSafeUpdates,
            DaemonTopic::ResourceTick,
        ]
    );

    // Unsubscribe Client A from SentinelAppTrashed and verify filtering updates immediately.
    let remaining = client_a
        .unsubscribe_events(vec![DaemonTopic::SentinelAppTrashed])
        .await
        .expect("unsubscribe A");
    assert_eq!(remaining, vec![DaemonTopic::AgentBurnUpdate]);
    assert_eq!(bus.subscriber_count(DaemonTopic::SentinelAppTrashed), 0);

    bus.publish(DaemonEvent::SentinelAppTrashed {
        app_name: "Zoom".to_string(),
        trigger_path: "/Applications/Zoom.app".to_string(),
        remnant_count: 1,
        remnant_bytes: 4096,
        captured_at_ms: 1_700_000_002_000,
    });
    let burn2 = AgentBurnSnapshot::from_window(3, 5, 250_000, 19.5, 4.0, 20.0);
    assert_eq!(burn2.threshold, BurnThreshold::Critical95);
    bus.publish(DaemonEvent::AgentBurnUpdate {
        burn: burn2.clone(),
    });

    let next_a = tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
        .await
        .expect("client A next recv timeout")
        .expect("client A next recv ok");
    assert_eq!(next_a.event, DaemonEvent::AgentBurnUpdate { burn: burn2 });

    shutdown.cancel();
    drop(client_a);
    drop(client_b);
    tokio::time::timeout(Duration::from_secs(5), srv_task)
        .await
        .expect("server shutdown timeout")
        .expect("server join")
        .expect("server ok");
}

#[tokio::test]
async fn pubsub_retained_replay_and_clean_disconnect_cleanup_and_legacy_compat() {
    let tmp = TempDir::new().expect("tempdir");
    let endpoint = test_endpoint(&tmp, "cleanup");
    let backend = test_backend(&tmp);
    let shutdown = CancellationToken::new();

    let server = DaemonServer::bind_with_options(
        DaemonServerConfig {
            endpoint: endpoint.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        },
        backend,
        None,
        shutdown.clone(),
    )
    .await
    .expect("bind daemon");
    let bus = server.event_bus();
    let srv_task = tokio::spawn(async move { server.serve().await });

    // Pre-publish retained state before any subscriber connects.
    let initial_burn = AgentBurnSnapshot::from_window(1, 5, 50_000, 4.25, 1.1, 20.0);
    bus.publish(DaemonEvent::AgentBurnUpdate {
        burn: initial_burn.clone(),
    });
    bus.publish(DaemonEvent::PendingSafeUpdates {
        count: 2,
        sample_names: vec!["jq".to_string(), "git".to_string()],
    });

    // 1. Legacy client (never subscribes) runs Execute + SubmitJob + AttachJob cleanly.
    let legacy_client = connect_existing(&endpoint, ClientKind::Gui)
        .await
        .expect("connect legacy")
        .expect("daemon legacy");
    let (ev_tx, mut ev_rx) = mpsc::channel::<CoreEvent>(16);
    legacy_client
        .execute(
            CoreCommand::SampleResourcesLite,
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("legacy execute");
    let got_tick = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv())
        .await
        .expect("legacy event timeout");
    assert!(matches!(got_tick, Some(CoreEvent::ResourceTick(_))));

    let job = legacy_client
        .submit_background_job("compat-job".to_string(), CoreCommand::SampleResourcesLite)
        .await
        .expect("submit job");
    let (job_ev_tx, _job_ev_rx) = mpsc::channel::<CoreEvent>(16);
    let attached = legacy_client
        .attach_background_job(job.job_id, job_ev_tx, CancellationToken::new())
        .await
        .expect("attach job");
    assert_eq!(attached.label, "compat-job");

    // 2. Subscribed client receives retained snapshots immediately on subscribe.
    let sub_client = connect_existing(&endpoint, ClientKind::Gui)
        .await
        .expect("connect sub")
        .expect("daemon sub");
    let mut sub_rx = sub_client
        .subscribe_events(Vec::new())
        .await
        .expect("subscribe all");
    assert_eq!(bus.receiver_count(), 1);
    for topic in DaemonTopic::ALL {
        assert_eq!(bus.subscriber_count(topic), 1);
    }

    let first = tokio::time::timeout(Duration::from_secs(5), sub_rx.recv())
        .await
        .expect("retained 1 timeout")
        .expect("retained 1 ok");
    let second = tokio::time::timeout(Duration::from_secs(5), sub_rx.recv())
        .await
        .expect("retained 2 timeout")
        .expect("retained 2 ok");
    assert_eq!(
        first.event,
        DaemonEvent::AgentBurnUpdate { burn: initial_burn }
    );
    assert_eq!(
        second.event,
        DaemonEvent::PendingSafeUpdates {
            count: 2,
            sample_names: vec!["jq".to_string(), "git".to_string()],
        }
    );

    // 3. Disconnect subscribed client and verify zero leaked topic counters or receivers
    //    using event-driven `subscribers_changed()` notification (no bare sleep).
    drop(sub_rx);
    drop(sub_client);
    tokio::time::timeout(Duration::from_secs(5), async {
        while bus.has_any_subscribers() {
            bus.subscribers_changed().await;
        }
        while bus.receiver_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("disconnect cleanup timeout");

    for topic in DaemonTopic::ALL {
        assert_eq!(bus.subscriber_count(topic), 0);
    }
    assert_eq!(bus.receiver_count(), 0);

    shutdown.cancel();
    drop(legacy_client);
    tokio::time::timeout(Duration::from_secs(5), srv_task)
        .await
        .expect("server shutdown timeout")
        .expect("server join")
        .expect("server ok");
}

#[cfg(unix)]
#[tokio::test]
async fn pubsub_backpressure_drop_oldest_never_stalls_daemon_or_fast_client() {
    use broomie_core::build_id;
    use broomie_core::daemon::protocol::{
        ClientFrame, DAEMON_PROTOCOL_VERSION, ServerFrame, read_frame, write_frame,
    };
    use tokio::io::BufReader;
    use tokio::sync::oneshot;

    let tmp = TempDir::new().expect("tempdir");
    let endpoint = test_endpoint(&tmp, "backpressure");
    let backend = test_backend(&tmp);
    let shutdown = CancellationToken::new();

    // Tight broadcast ring (capacity = 4) to exercise drop-oldest deterministically.
    let server = DaemonServer::bind_with_options(
        DaemonServerConfig {
            endpoint: endpoint.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        },
        backend,
        None,
        shutdown.clone(),
    )
    .await
    .expect("bind daemon")
    .with_event_bus_capacity_for_test(4);
    let bus = server.event_bus();
    let srv_task = tokio::spawn(async move { server.serve().await });

    // Slow raw client subscribes, signals ready via oneshot, then pauses reading until released.
    let (slow_ready_tx, slow_ready_rx) = oneshot::channel::<()>();
    let (slow_resume_tx, slow_resume_rx) = oneshot::channel::<()>();
    let slow_sock_path = endpoint.socket_path.clone();
    let slow_task = tokio::spawn(async move {
        let stream = tokio::net::UnixStream::connect(&slow_sock_path)
            .await
            .expect("slow connect");
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        write_frame(
            &mut w,
            &ClientFrame::Hello {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                binary_version: env!("CARGO_PKG_VERSION").to_string(),
                build_id: build_id().to_string(),
                client_kind: ClientKind::Gui,
                storage_schema_version: None,
            },
        )
        .await
        .expect("slow hello");
        let welcome = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("slow welcome")
            .expect("some welcome");
        assert!(matches!(welcome, ServerFrame::Welcome { .. }));

        write_frame(
            &mut w,
            &ClientFrame::SubscribeEvents {
                req_id: 1,
                topics: vec![DaemonTopic::TriggerAlert],
            },
        )
        .await
        .expect("slow subscribe");
        let ack = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("slow ack")
            .expect("some ack");
        assert!(matches!(
            ack,
            ServerFrame::SubscriptionAck { req_id: 1, .. }
        ));

        slow_ready_tx.send(()).expect("signal slow ready");
        slow_resume_rx.await.expect("wait resume");

        // Drain frames until we observe the final published event (alert-99).
        let mut max_dropped = 0u64;
        let mut saw_final = false;
        let mut received_count = 0usize;
        while !saw_final {
            let frame = tokio::time::timeout(
                Duration::from_secs(5),
                read_frame::<_, ServerFrame>(&mut reader),
            )
            .await
            .expect("slow read timeout")
            .expect("slow read ok")
            .expect("slow frame");
            if let ServerFrame::PushEvent { dropped, event, .. } = frame {
                received_count += 1;
                max_dropped = max_dropped.max(dropped);
                if let DaemonEvent::TriggerAlert { ref rule_id, .. } = *event
                    && rule_id == "alert-99"
                {
                    saw_final = true;
                }
            }
        }
        (received_count, max_dropped)
    });

    tokio::time::timeout(Duration::from_secs(5), slow_ready_rx)
        .await
        .expect("slow ready timeout")
        .expect("slow ready ok");

    // Fast client subscribes to the same topic and actively drains.
    let fast_client = connect_existing(&endpoint, ClientKind::Gui)
        .await
        .expect("fast connect")
        .expect("fast daemon");
    let mut fast_rx = fast_client
        .subscribe_events(vec![DaemonTopic::TriggerAlert])
        .await
        .expect("fast subscribe");

    // Burst 100 events while slow client is paused. Publishing must complete immediately without
    // stalling, and fast client's concurrent RPC (`daemon_status`) must respond promptly.
    for i in 0..100u32 {
        bus.publish(DaemonEvent::TriggerAlert {
            rule_id: format!("alert-{i}"),
            title: format!("Alert {i}"),
            detail: "burst payload ".repeat(128),
            triggered_at_ms: i64::from(i),
        });
    }

    let status = tokio::time::timeout(Duration::from_secs(5), fast_client.daemon_status())
        .await
        .expect("fast rpc must not stall behind slow subscriber")
        .expect("daemon_status ok");
    assert!(status.connected_clients >= 2);

    // Verify fast client receives the tail event (or lagged then tail — never stalled).
    let mut fast_saw_final = false;
    while !fast_saw_final {
        match tokio::time::timeout(Duration::from_secs(5), fast_rx.recv())
            .await
            .expect("fast recv timeout")
        {
            Ok(ev) => {
                if let DaemonEvent::TriggerAlert { ref rule_id, .. } = ev.event
                    && rule_id == "alert-99"
                {
                    fast_saw_final = true;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(err) => panic!("fast recv failed: {err}"),
        }
    }

    // Release the slow client: it must receive the newest event (`alert-99`) and either report
    // `dropped > 0` or fewer than 100 events (drop-oldest when ring wrapped).
    slow_resume_tx.send(()).expect("signal slow resume");
    let (slow_received, slow_dropped) = tokio::time::timeout(Duration::from_secs(5), slow_task)
        .await
        .expect("slow task timeout")
        .expect("slow task join");
    assert!(
        slow_received < 100 || slow_dropped > 0,
        "expected bounded backpressure on slow client (received={slow_received}, dropped={slow_dropped})"
    );

    shutdown.cancel();
    drop(fast_client);
    tokio::time::timeout(Duration::from_secs(5), srv_task)
        .await
        .expect("server shutdown timeout")
        .expect("server join")
        .expect("server ok");
}

async fn post_http_json(
    addr: std::net::SocketAddr,
    path: &str,
    body: &serde_json::Value,
) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let payload = serde_json::to_vec(body).expect("serialize body");
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback ingest");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write head");
    stream.write_all(&payload).await.expect("write body");
    stream.flush().await.expect("flush");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read resp");
    String::from_utf8_lossy(&resp).into_owned()
}

#[tokio::test]
async fn f04_agent_ingest_hosted_and_standalone_forward_stuck_loop_to_daemon_pubsub() {
    use broomie_core::{
        AgentIngestServerConfig, StuckLoopDetectorConfig, serve_agent_ingest_on_listener,
    };

    let tmp = TempDir::new().expect("tempdir");
    let backend = test_backend(&tmp);
    let endpoint = test_endpoint(&tmp, "f04-ingest-pubsub");
    let shutdown = CancellationToken::new();
    let (ingest_ready_tx, ingest_ready_rx) = tokio::sync::oneshot::channel();

    let ingest_cfg = AgentIngestServerConfig {
        bind_addr: "127.0.0.1:0".parse().expect("loopback addr"),
        loop_detector: StuckLoopDetectorConfig {
            min_repeated_failures: 3,
            min_loop_tokens: 100,
            min_loop_duration_ms: 1,
            window_ms: 600_000,
        },
        ..AgentIngestServerConfig::default()
    };

    let server = DaemonServer::bind_with_options(
        DaemonServerConfig {
            endpoint: endpoint.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: true,
        },
        Arc::clone(&backend),
        None,
        shutdown.clone(),
    )
    .await
    .expect("bind daemon")
    .with_agent_ingest(ingest_cfg, Some(ingest_ready_tx))
    .expect("enable opt-in loopback agent ingest");

    let srv_task = tokio::spawn(server.serve());
    let hosted_addr = tokio::time::timeout(Duration::from_secs(5), ingest_ready_rx)
        .await
        .expect("hosted ingest ready timeout")
        .expect("hosted ingest ready addr");

    // Subscribe to DaemonTopic::TriggerAlert via DaemonClient.
    let client = connect_existing(&endpoint, ClientKind::Gui)
        .await
        .expect("connect daemon")
        .expect("daemon listening");
    let mut rx = client
        .subscribe_events(vec![DaemonTopic::TriggerAlert])
        .await
        .expect("subscribe TriggerAlert");

    // 1. Trigger a stuck loop against the daemon-hosted AgentIngest server.
    for i in 0..3u64 {
        let body = serde_json::json!({
            "session_id": "sess-hosted-loop",
            "harness_id": "claude-code",
            "event": "tool_result",
            "tool_name": "bash",
            "status": "error",
            "tokens_in": 400,
            "tokens_out": 200,
            "duration_ms": 500,
            "timestamp_ms": 1_700_000_000_000u64 + i * 2_000,
            "error": "cargo test failed"
        });
        let resp = post_http_json(hosted_addr, "/v1/hooks", &body).await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected resp: {resp}"
        );
    }

    let hosted_push = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("hosted TriggerAlert push timeout")
        .expect("hosted TriggerAlert recv");
    match hosted_push.event {
        DaemonEvent::TriggerAlert {
            rule_id,
            title,
            detail,
            ..
        } => {
            assert_eq!(rule_id, "agent_ingest.stuck_loop:sess-hosted-loop");
            assert!(title.contains("claude"), "unexpected title: {title}");
            assert!(title.contains("bash"));
            assert!(!detail.is_empty());
        }
        other => panic!("expected DaemonEvent::TriggerAlert from hosted ingest, got {other:?}"),
    }

    // 2. Trigger a stuck loop against a standalone AgentIngest listener forwarding to `endpoint`.
    let standalone_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind standalone ingest");
    let standalone_addr = standalone_listener.local_addr().expect("standalone addr");
    let standalone_cancel = CancellationToken::new();
    let standalone_db = Arc::new(
        broomie_storage::StorageDb::open(&tmp.path().join("standalone_ingest.db"))
            .expect("open standalone db"),
    );
    let standalone_pricing = Arc::new(broomie_monitor::PricingCatalog::default());
    let standalone_cfg = AgentIngestServerConfig {
        bind_addr: standalone_addr,
        loop_detector: StuckLoopDetectorConfig {
            min_repeated_failures: 3,
            min_loop_tokens: 100,
            min_loop_duration_ms: 1,
            window_ms: 600_000,
        },
        daemon_endpoint: Some(endpoint.clone()),
        ..AgentIngestServerConfig::default()
    };
    let standalone_task = tokio::spawn(serve_agent_ingest_on_listener(
        standalone_listener,
        standalone_cfg,
        standalone_db,
        standalone_pricing,
        None,
        None,
        None,
        standalone_cancel.clone(),
    ));

    for i in 0..3u64 {
        let body = serde_json::json!({
            "session_id": "sess-standalone-loop",
            "harness_id": "codex",
            "event": "tool_result",
            "tool_name": "pytest",
            "status": "error",
            "tokens_in": 500,
            "tokens_out": 250,
            "duration_ms": 500,
            "timestamp_ms": 1_700_000_100_000u64 + i * 2_000,
            "error": "assertion failed"
        });
        let resp = post_http_json(standalone_addr, "/v1/hooks", &body).await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected resp: {resp}"
        );
    }

    let fwd_push = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("forwarded TriggerAlert push timeout")
        .expect("forwarded TriggerAlert recv");
    match fwd_push.event {
        DaemonEvent::TriggerAlert { rule_id, title, .. } => {
            assert_eq!(rule_id, "agent_ingest.stuck_loop:sess-standalone-loop");
            assert!(title.contains("codex"));
            assert!(title.contains("pytest"));
        }
        other => {
            panic!("expected DaemonEvent::TriggerAlert from standalone forwarding, got {other:?}")
        }
    }

    standalone_cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), standalone_task)
        .await
        .expect("standalone join timeout")
        .expect("standalone join")
        .expect("standalone ok");

    shutdown.cancel();
    drop(client);
    tokio::time::timeout(Duration::from_secs(5), srv_task)
        .await
        .expect("server shutdown timeout")
        .expect("server join")
        .expect("server ok");
}
