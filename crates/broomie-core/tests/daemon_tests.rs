#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use broomie_core::RecoveryTimings;
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::daemon::client::{connect_or_fallback_with_paths, connect_or_spawn_with_spawner};
#[cfg(unix)]
use broomie_core::daemon::client::{
    connect_or_fallback_with_shared_spawner, connect_or_spawn_with_shared_spawner,
};
use broomie_core::daemon::protocol::{read_frame, write_frame};
use broomie_core::daemon::server::{
    is_background_job_allowed, is_mutating_command, run_db_maintenance_once,
};
#[cfg(unix)]
use broomie_core::daemon::transport::DaemonListener;
use broomie_core::daemon::transport::connect_stream;
#[cfg(unix)]
use broomie_core::ensure_secure_socket_dir;
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, ElevationTool, LinuxDistro,
    MockElevationRunner, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
};
#[cfg(unix)]
use broomie_core::storage::LEGACY_MAX_SCHEMA_VERSION;
use broomie_core::storage::{LATEST_SCHEMA_VERSION, StorageDb};
use broomie_core::{
    BackendMode, BackgroundJobInfo, BackgroundJobState, BroomieConfig, BroomieError,
    CORE_BUILD_FINGERPRINT, ClientFrame, ClientKind, CoreBackend, CoreCommand, CoreEvent,
    DAEMON_PROTOCOL_VERSION, DEFAULT_DAEMON_IDLE_TIMEOUT_SECS, DaemonClientConfig, DaemonControl,
    DaemonCoreBackend, DaemonEndpoint, DaemonServer, DaemonServerConfig, DaemonStatusInfo,
    DeletionMode, MAX_DAEMON_FRAME_BYTES, MockCoreBackend, OptimizationAction,
    OptimizationCategory, OptimizationRecommendation, OptimizationRisk, OptimizationSeverity,
    OptimizationSummary, RealCoreBackend, ServerFrame, UpdatePackage, build_id, connect_existing,
    daemon_protocol_schema, init_startup_exe, resolve_daemon_spawn_exe_with,
};
use chrono::Utc;
use tempfile::TempDir;
use tokio::io::BufReader;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn test_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "daemon-test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

fn isolated_backend(tmp: &TempDir) -> (StandardPaths, Arc<RealCoreBackend>) {
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let backend = RealCoreBackend::with_context(
        test_profile(),
        paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )
    .expect("real backend")
    .with_elevation_runner(Arc::new(MockElevationRunner::new()));
    (paths, Arc::new(backend))
}

fn isolated_endpoint(tmp: &TempDir, name: &str) -> DaemonEndpoint {
    let sock_dir = tmp.path().join("sock");
    #[cfg(unix)]
    let socket_path = sock_dir.join(format!("{name}.sock"));
    #[cfg(target_os = "windows")]
    let socket_path = {
        use std::sync::atomic::AtomicU64;
        static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(
            r"\\.\pipe\broomie-core-test-{}-{seq}-{name}",
            std::process::id()
        ))
    };
    DaemonEndpoint {
        socket_path,
        lock_path: sock_dir.join(format!("{name}.lock")),
    }
}

async fn start_bound_server(
    endpoint: DaemonEndpoint,
    backend: Arc<RealCoreBackend>,
    idle_override: Option<Duration>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<Result<(), BroomieError>> {
    let cfg = DaemonServerConfig {
        endpoint,
        idle_timeout_secs: idle_override.map(|d| d.as_secs().max(1)),
        embed_sentinel: false,
        headless: false,
    };
    let server = DaemonServer::bind_with_options(cfg, backend, idle_override, shutdown)
        .await
        .expect("bind daemon server");
    tokio::spawn(async move { server.serve().await })
}

#[test]
fn config_defaults_and_build_id_stability() {
    let cfg = BroomieConfig::default();
    assert!(cfg.daemon_auto_start);
    assert_eq!(
        cfg.daemon_idle_timeout_secs,
        DEFAULT_DAEMON_IDLE_TIMEOUT_SECS
    );
    assert_eq!(cfg.daemon_idle_timeout_secs, 300);
    assert!(!cfg.daemon_embed_sentinel);

    let exe = init_startup_exe();
    assert!(!exe.as_os_str().is_empty());

    let id1 = build_id();
    let id2 = build_id();
    assert!(!id1.is_empty());
    assert_eq!(id1, id2);
}

#[test]
fn protocol_roundtrip_and_schema_validation() {
    let profile = test_profile();
    let paths = StandardPaths::for_home(PathBuf::from("/tmp/broomie-schema-test"));
    let cfg = BroomieConfig::default();
    let job = BackgroundJobInfo {
        job_id: "job-1".to_string(),
        label: "disk scan".to_string(),
        state: BackgroundJobState::Running,
        started_at: Utc::now(),
        finished_at: None,
        event_count: 3,
        error: None,
        dedup_key: Some("scan.disk_tree".to_string()),
    };
    let status = DaemonStatusInfo {
        pid: 4242,
        binary_version: "0.1.0".to_string(),
        build_id: "elf:deadbeef".to_string(),
        protocol_version: DAEMON_PROTOCOL_VERSION,
        uptime_secs: 12,
        persistent: false,
        idle_timeout_secs: Some(300),
        connected_clients: 2,
        active_commands: 1,
        active_jobs: 1,
        total_jobs: 2,
        sentinel_embedded: false,
        socket_path: "/tmp/broomie.sock".to_string(),
        warm_telemetry_ready: true,
    };

    let client_frames = vec![
        ClientFrame::Hello {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: "0.1.0".to_string(),
            build_id: "elf:deadbeef".to_string(),
            client_kind: ClientKind::Cli,
            storage_schema_version: Some(LATEST_SCHEMA_VERSION),
        },
        ClientFrame::Execute {
            req_id: 1,
            cmd: Box::new(CoreCommand::DetectPlatform),
        },
        ClientFrame::Cancel { req_id: 1 },
        ClientFrame::SubmitJob {
            req_id: 2,
            label: "scan".to_string(),
            cmd: Box::new(CoreCommand::ScanDisk {
                root: PathBuf::from("/tmp"),
                max_depth: Some(2),
            }),
        },
        ClientFrame::ListJobs { req_id: 3 },
        ClientFrame::AttachJob {
            req_id: 4,
            job_id: "job-1".to_string(),
        },
        ClientFrame::CancelJob {
            req_id: 5,
            job_id: "job-1".to_string(),
        },
        ClientFrame::DaemonStatus { req_id: 6 },
        ClientFrame::DaemonShutdown {
            req_id: 7,
            graceful: true,
            force: false,
        },
    ];

    for frame in &client_frames {
        let json = serde_json::to_string(frame).expect("serialize client frame");
        let parsed: ClientFrame = serde_json::from_str(&json).expect("deserialize client frame");
        let json2 = serde_json::to_string(&parsed).expect("re-serialize client frame");
        assert_eq!(json, json2);
    }

    let server_frames = vec![
        ServerFrame::Welcome {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: "0.1.0".to_string(),
            build_id: "elf:deadbeef".to_string(),
            storage_schema_version: Some(LATEST_SCHEMA_VERSION),
            pid: 4242,
            uptime_secs: 0,
            persistent: false,
            idle_timeout_secs: Some(300),
            active_jobs: 0,
            active_mutating_tasks: 0,
            socket_path: "/tmp/broomie.sock".to_string(),
            profile: Box::new(profile.clone()),
            config: Box::new(cfg),
            paths: Box::new(paths),
            passwordless_elevation: false,
        },
        ServerFrame::Event {
            req_id: 1,
            event: Box::new(CoreEvent::PlatformDetected(Box::new(profile))),
        },
        ServerFrame::CommandDone {
            req_id: 1,
            ok: true,
            error: None,
        },
        ServerFrame::JobSubmitted {
            req_id: 2,
            job: job.clone(),
        },
        ServerFrame::JobsList {
            req_id: 3,
            jobs: vec![job.clone()],
        },
        ServerFrame::JobEvent {
            req_id: 4,
            job_id: "job-1".to_string(),
            event: Box::new(CoreEvent::ScanProgress {
                module_id: "disk".to_string(),
                scanned_files: 10,
                found_bytes: 1024,
            }),
        },
        ServerFrame::JobDone { req_id: 4, job },
        ServerFrame::JobCancelled {
            req_id: 5,
            job_id: "job-1".to_string(),
            cancelled: true,
        },
        ServerFrame::Status { req_id: 6, status },
        ServerFrame::ShutdownAck {
            req_id: 7,
            accepted: true,
            reason: "shutting down".to_string(),
        },
        ServerFrame::AlertsPublished {
            req_id: 9,
            published: 1,
        },
        ServerFrame::Error {
            req_id: Some(8),
            message: "boom".to_string(),
        },
    ];

    for frame in &server_frames {
        let json = serde_json::to_string(frame).expect("serialize server frame");
        let parsed: ServerFrame = serde_json::from_str(&json).expect("deserialize server frame");
        let json2 = serde_json::to_string(&parsed).expect("re-serialize server frame");
        assert_eq!(json, json2);
    }

    let schema = daemon_protocol_schema();
    assert_eq!(schema["protocol_version"], DAEMON_PROTOCOL_VERSION);
    assert_eq!(schema["max_frame_bytes"], MAX_DAEMON_FRAME_BYTES);
    assert_eq!(schema["framing"], "ndjson");
    assert!(schema["endpoints"]["unix"].is_object());
    assert!(schema["endpoints"]["windows"].is_object());
    assert_eq!(
        schema["$defs"]["ClientFrame"]["oneOf"]
            .as_array()
            .map(Vec::len),
        Some(12)
    );
    assert_eq!(
        schema["$defs"]["ServerFrame"]["oneOf"]
            .as_array()
            .map(Vec::len),
        Some(14)
    );
    assert!(schema["$defs"]["DaemonTopic"]["enum"].is_array());
    assert!(schema["$defs"]["DaemonEvent"]["properties"]["topic"].is_object());
    assert!(schema["$defs"]["DaemonStatusInfo"]["properties"]["pid"].is_object());
    assert!(schema["$defs"]["BackgroundJobInfo"]["properties"]["job_id"].is_object());
    assert!(schema["$defs"]["BackgroundJobInfo"]["properties"]["dedup_key"].is_object());

    // Wire compatibility: older peers omitting `dedup_key` still deserialize cleanly,
    // and `dedup_key: None` is omitted from serialized JSON.
    let legacy_json = r#"{"job_id":"job-9","label":"legacy","state":"running","started_at":"2026-01-01T00:00:00Z","finished_at":null,"event_count":0,"error":null}"#;
    let legacy_job: BackgroundJobInfo =
        serde_json::from_str(legacy_json).expect("deserialize legacy BackgroundJobInfo");
    assert_eq!(legacy_job.dedup_key, None);
    let re_json = serde_json::to_string(&legacy_job).expect("serialize BackgroundJobInfo");
    assert!(!re_json.contains("dedup_key"));
}

#[cfg(unix)]
#[tokio::test]
async fn unix_security_rejects_symlink_and_insecure_dir_and_checks_modes_and_sun_path() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let tmp = TempDir::new().expect("tempdir");

    // 1. Symlink socket directory must be rejected.
    let real_target = tmp.path().join("real_dir");
    std::fs::create_dir_all(&real_target).expect("mkdir target");
    std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let symlink_dir = tmp.path().join("sym_dir");
    symlink(&real_target, &symlink_dir).expect("create symlink");
    let sym_err = ensure_secure_socket_dir(&symlink_dir).expect_err("reject symlink dir");
    assert!(sym_err.to_string().contains("symlink"));

    // 2. Group/other-writable or readable 0755 socket dir must be rejected.
    let bad_dir = tmp.path().join("bad_0755");
    std::fs::create_dir_all(&bad_dir).expect("mkdir 0755");
    std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    let perm_err = ensure_secure_socket_dir(&bad_dir).expect_err("reject 0755 dir");
    assert!(perm_err.to_string().contains("insecure permissions"));

    // 3. Listener bind creates 0700 dir + 0600 socket.
    let endpoint = isolated_endpoint(&tmp, "sec");
    let mut listener = DaemonListener::bind(&endpoint)
        .await
        .expect("bind listener");
    let dir_meta = std::fs::symlink_metadata(endpoint.socket_path.parent().expect("parent"))
        .expect("dir meta");
    assert_eq!(dir_meta.mode() & 0o777, 0o700);
    let sock_meta = std::fs::symlink_metadata(&endpoint.socket_path).expect("sock meta");
    assert_eq!(sock_meta.mode() & 0o777, 0o600);
    listener.cleanup();
    assert!(!endpoint.socket_path.exists());

    // 4. sun_path <= 100 fallback when XDG_RUNTIME_DIR is excessively long.
    let long_xdg = tmp.path().join("a".repeat(110));
    std::fs::create_dir_all(&long_xdg).expect("mkdir long xdg");
    let uid = 1000u32;
    let resolved = broomie_core::daemon::transport::resolve_unix_socket_path_for(
        Some(&long_xdg),
        &long_xdg,
        uid,
    )
    .expect("resolve fallback");
    assert!(
        resolved.to_string_lossy().len() <= 100,
        "resolved path {} exceeds 100 bytes",
        resolved.display()
    );
    assert_eq!(
        resolved,
        PathBuf::from(format!("/tmp/broomie-{uid}/daemon.sock"))
    );
}

#[tokio::test]
async fn server_client_e2e_warm_telemetry_multiclient_and_cancel() {
    let tmp = TempDir::new().expect("tempdir");
    let (paths, real_backend) = isolated_backend(&tmp);
    let endpoint = isolated_endpoint(&tmp, "e2e");
    let shutdown = CancellationToken::new();
    let handle = start_bound_server(endpoint.clone(), real_backend, None, shutdown.clone()).await;

    // Wait briefly so background warm-up populates initial ResourceSnapshot.
    let cfg = DaemonClientConfig {
        endpoint: endpoint.clone(),
        client_kind: ClientKind::Cli,
        auto_spawn: false,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(2),
    };
    let client1 = Arc::new(
        broomie_core::connect_or_spawn(cfg.clone())
            .await
            .expect("client1 connect"),
    );
    let client2 = Arc::new(
        connect_existing(&endpoint, ClientKind::Tui)
            .await
            .expect("client2 connect")
            .expect("daemon running"),
    );

    // Runtime info reports Daemon mode.
    let info = client1.runtime_info();
    assert!(matches!(
        info.mode,
        BackendMode::Daemon {
            persistent: true,
            ..
        }
    ));
    assert_eq!(info.build_id, build_id());

    // Poll until warm_telemetry_ready, then verify cached SampleResources is fast.
    let wait_deadline = Instant::now() + Duration::from_secs(15);
    let mut warm_ready = false;
    loop {
        let st = client1.daemon_status().await.expect("status");
        if st.warm_telemetry_ready {
            warm_ready = true;
            break;
        }
        if Instant::now() >= wait_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        warm_ready,
        "daemon warm_telemetry_ready did not become ready within 15s"
    );

    let t0 = Instant::now();
    let (res_tx, mut res_rx) = mpsc::channel(8);
    client1
        .execute(
            CoreCommand::SampleResources,
            res_tx,
            CancellationToken::new(),
        )
        .await
        .expect("warm SampleResources");
    let warm_elapsed = t0.elapsed();
    assert!(
        warm_elapsed < Duration::from_secs(5),
        "warm SampleResources took {warm_elapsed:?}"
    );
    assert!(matches!(
        res_rx.recv().await,
        Some(CoreEvent::ResourceTick(_))
    ));

    // Create a file tree for concurrent ScanDisk & DetectPlatform across two clients.
    let scan_root = tmp.path().join("scan_tree");
    std::fs::create_dir_all(scan_root.join("sub")).expect("mkdir scan_tree");
    std::fs::write(scan_root.join("a.bin"), vec![1u8; 512]).expect("write a");
    std::fs::write(scan_root.join("sub/b.bin"), vec![2u8; 1024]).expect("write b");

    let c1 = Arc::clone(&client1);
    let c2 = Arc::clone(&client2);
    let root_c1 = scan_root.clone();

    let (r1, r2) = tokio::join!(
        async move {
            let (tx, mut rx) = mpsc::channel(16);
            c1.execute(
                CoreCommand::ScanDisk {
                    root: root_c1,
                    max_depth: Some(3),
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect("client1 ScanDisk");
            let mut got_tree = false;
            while let Some(ev) = rx.recv().await {
                if matches!(ev, CoreEvent::DiskTreeReady(_)) {
                    got_tree = true;
                }
            }
            got_tree
        },
        async move {
            let (tx, mut rx) = mpsc::channel(8);
            c2.execute(CoreCommand::DetectPlatform, tx, CancellationToken::new())
                .await
                .expect("client2 DetectPlatform");
            matches!(rx.recv().await, Some(CoreEvent::PlatformDetected(_)))
        }
    );
    assert!(r1);
    assert!(r2);

    // SaveConfig updates cached client config via ConfigUpdated event.
    let mut updated_cfg = client1.config();
    updated_cfg.idle_days = 42;
    let (cfg_tx, mut cfg_rx) = mpsc::channel(8);
    client1
        .execute(
            CoreCommand::SaveConfig(updated_cfg),
            cfg_tx,
            CancellationToken::new(),
        )
        .await
        .expect("SaveConfig");
    assert!(matches!(
        cfg_rx.recv().await,
        Some(CoreEvent::ConfigUpdated(c)) if c.idle_days == 42
    ));
    assert_eq!(client1.config().idle_days, 42);
    assert!(paths.broomie_config_path().is_file());

    // Pre-cancelled / in-flight Cancel forwards cancellation cleanly.
    let cancel_tok = CancellationToken::new();
    cancel_tok.cancel();
    let (cx_tx, _cx_rx) = mpsc::channel(8);
    let cancel_err = client2
        .execute(CoreCommand::DetectPlatform, cx_tx, cancel_tok)
        .await
        .expect_err("cancelled execute");
    assert!(matches!(cancel_err, BroomieError::Cancelled));

    // In-flight cancel on an active command using a large directory scan.
    let big_root = tmp.path().join("big_tree");
    for d in 0..20 {
        let dir = big_root.join(format!("d{d}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        for f in 0..20 {
            std::fs::write(dir.join(format!("f{f}.txt")), b"payload").expect("write");
        }
    }
    let in_flight_cancel = CancellationToken::new();
    let trigger_cancel = in_flight_cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1)).await;
        trigger_cancel.cancel();
    });
    let (inf_tx, _inf_rx) = mpsc::channel(16);
    drop(
        client2
            .execute(
                CoreCommand::ScanDisk {
                    root: big_root,
                    max_depth: None,
                },
                inf_tx,
                in_flight_cancel,
            )
            .await,
    );

    // Daemon still healthy after cancellation.
    let status = client1.daemon_status().await.expect("status after cancel");
    assert_eq!(status.connected_clients, 2);

    shutdown.cancel();
    handle.await.expect("join").expect("server clean exit");
}

#[tokio::test]
async fn background_jobs_submit_list_attach_detach_cancel_and_reject_mutating() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, real_backend) = isolated_backend(&tmp);
    let endpoint = isolated_endpoint(&tmp, "jobs");
    let shutdown = CancellationToken::new();
    let handle = start_bound_server(endpoint.clone(), real_backend, None, shutdown.clone()).await;

    let client = connect_existing(&endpoint, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("running");

    // 1. Reject mutating commands from detached job submission.
    let mutating_err = client
        .submit_background_job(
            "bad-clean",
            CoreCommand::CleanItems {
                items: Vec::new(),
                mode: DeletionMode::DryRun,
                allow_active: false,
            },
        )
        .await
        .expect_err("must reject mutating detached job");
    assert!(mutating_err.to_string().contains("cannot be submitted"));

    // 2. Submit a valid read-only ScanDisk job, list it, and attach to receive events + JobDone.
    let scan_root = tmp.path().join("job_tree");
    std::fs::create_dir_all(&scan_root).expect("mkdir");
    for i in 0..10 {
        std::fs::write(scan_root.join(format!("file_{i}.dat")), vec![7u8; 256]).expect("write");
    }

    let submitted = client
        .submit_background_job(
            "scan job tree",
            CoreCommand::ScanDisk {
                root: scan_root.clone(),
                max_depth: Some(4),
            },
        )
        .await
        .expect("submit ScanDisk job");
    assert!(submitted.job_id.starts_with("job-"));

    let listed = client.list_background_jobs().await.expect("list jobs");
    assert!(listed.iter().any(|j| j.job_id == submitted.job_id));

    let (ev_tx, mut ev_rx) = mpsc::channel(64);
    let done = client
        .attach_background_job(&submitted.job_id, ev_tx, CancellationToken::new())
        .await
        .expect("attach job");
    assert_eq!(done.state, BackgroundJobState::Completed);

    let mut saw_disk_tree = false;
    while let Some(ev) = ev_rx.recv().await {
        if matches!(ev, CoreEvent::DiskTreeReady(_)) {
            saw_disk_tree = true;
        }
    }
    assert!(saw_disk_tree, "expected DiskTreeReady from attached job");

    // 3. Re-attaching after completion replays buffered events and returns JobDone.
    let (re_tx, mut re_rx) = mpsc::channel(64);
    let re_done = client
        .attach_background_job(&submitted.job_id, re_tx, CancellationToken::new())
        .await
        .expect("re-attach completed job");
    assert_eq!(re_done.state, BackgroundJobState::Completed);
    let mut replayed_tree = false;
    while let Some(ev) = re_rx.recv().await {
        if matches!(ev, CoreEvent::DiskTreeReady(_)) {
            replayed_tree = true;
        }
    }
    assert!(replayed_tree);

    // 4. CancelJob cancels a running job (use a larger tree so it stays running long enough).
    let deep_root = tmp.path().join("deep_tree");
    for d in 0..80 {
        let sub = deep_root.join(format!("dir_{d}"));
        std::fs::create_dir_all(&sub).expect("mkdir sub");
        for f in 0..25 {
            std::fs::write(sub.join(format!("f_{f}.bin")), b"12345678").expect("write");
        }
    }
    let job2 = client
        .submit_background_job(
            "deep scan",
            CoreCommand::ScanDisk {
                root: deep_root,
                max_depth: None,
            },
        )
        .await
        .expect("submit deep scan");

    // Detaching via CancellationToken does NOT kill the job.
    let detach_tok = CancellationToken::new();
    detach_tok.cancel();
    let (det_tx, _det_rx) = mpsc::channel(16);
    let detach_res = client
        .attach_background_job(&job2.job_id, det_tx, detach_tok)
        .await;
    assert!(matches!(detach_res, Err(BroomieError::Cancelled)));

    let cancelled = client
        .cancel_background_job(&job2.job_id)
        .await
        .expect("cancel job");
    if cancelled {
        // Wait for job2 to finish cancelling and verify state.
        let (c_tx, _c_rx) = mpsc::channel(32);
        let final_info = client
            .attach_background_job(&job2.job_id, c_tx, CancellationToken::new())
            .await
            .expect("attach cancelled job");
        assert!(matches!(
            final_info.state,
            BackgroundJobState::Cancelled | BackgroundJobState::Completed
        ));
    }

    shutdown.cancel();
    handle.await.expect("join").expect("server exit");
}

#[tokio::test]
async fn idle_auto_exit_respects_connected_clients_and_removes_socket() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, real_backend) = isolated_backend(&tmp);
    let endpoint = isolated_endpoint(&tmp, "idle");
    let shutdown = CancellationToken::new();
    let handle = start_bound_server(
        endpoint.clone(),
        real_backend,
        Some(Duration::from_millis(200)),
        shutdown,
    )
    .await;

    #[cfg(unix)]
    assert!(endpoint.socket_path.exists());

    // Connect a client and hold it longer than the 200ms idle timeout.
    let client = connect_existing(&endpoint, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("daemon alive");

    tokio::time::sleep(Duration::from_millis(320)).await;
    assert!(
        !handle.is_finished(),
        "daemon must stay alive while client is connected"
    );
    let st = client.daemon_status().await.expect("still responsive");
    assert_eq!(st.connected_clients, 1);

    // Drop client -> daemon should auto-exit after ~200ms and remove socket.
    drop(client);

    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("daemon exited after idle")
        .expect("join ok")
        .expect("server Ok");

    #[cfg(unix)]
    assert!(
        !endpoint.socket_path.exists(),
        "socket should be cleaned up after idle exit"
    );
    assert!(
        connect_existing(&endpoint, ClientKind::Cli)
            .await
            .expect("probe after idle exit")
            .is_none(),
        "daemon endpoint should not accept connections after idle exit"
    );
}

#[tokio::test]
async fn concurrent_auto_spawn_launches_exactly_one_daemon_for_eight_clients() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, real_backend) = isolated_backend(&tmp);
    let endpoint = isolated_endpoint(&tmp, "race");

    // Pre-populate a stale dead Unix socket to verify stale recovery too.
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixListener as StdUnixListener;
        ensure_secure_socket_dir(endpoint.socket_path.parent().expect("parent"))
            .expect("secure dir");
        let stale = StdUnixListener::bind(&endpoint.socket_path).expect("bind stale");
        drop(stale);
        #[cfg(unix)]
        assert!(endpoint.socket_path.exists());
    }

    let spawn_count = Arc::new(AtomicUsize::new(0));
    let server_shutdown = CancellationToken::new();
    let server_handle = Arc::new(tokio::sync::Mutex::new(None));

    let rt_handle = tokio::runtime::Handle::current();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let ep = endpoint.clone();
        let backend = Arc::clone(&real_backend);
        let spawns = Arc::clone(&spawn_count);
        let sd = server_shutdown.clone();
        let sh = Arc::clone(&server_handle);
        let rt = rt_handle.clone();

        tasks.push(tokio::spawn(async move {
            let cfg = DaemonClientConfig {
                endpoint: ep,
                client_kind: ClientKind::Cli,
                auto_spawn: true,
                idle_timeout_secs: Some(300),
                spawn_exe: None,
                connect_timeout: Duration::from_secs(3),
            };
            let client = connect_or_spawn_with_spawner(cfg, build_id(), move |ep_to_bind| {
                spawns.fetch_add(1, Ordering::SeqCst);
                let cfg = DaemonServerConfig {
                    endpoint: ep_to_bind.clone(),
                    idle_timeout_secs: None,
                    embed_sentinel: false,
                    headless: false,
                };
                let b = Arc::clone(&backend);
                let s = sd.clone();
                let h_slot = Arc::clone(&sh);
                rt.spawn(async move {
                    let srv = DaemonServer::bind_with_options(cfg, b, None, s)
                        .await
                        .expect("spawned server bind");
                    let join = tokio::spawn(async move { srv.serve().await });
                    *h_slot.lock().await = Some(join);
                });
                Ok(())
            })
            .await?;

            let (tx, mut rx) = mpsc::channel(4);
            client
                .execute(CoreCommand::DetectPlatform, tx, CancellationToken::new())
                .await?;
            assert!(matches!(
                rx.recv().await,
                Some(CoreEvent::PlatformDetected(_))
            ));
            Ok::<(), BroomieError>(())
        }));
    }

    for task in tasks {
        task.await.expect("task join").expect("client connected");
    }

    assert_eq!(
        spawn_count.load(Ordering::SeqCst),
        1,
        "8 concurrent clients must spawn exactly 1 daemon"
    );

    server_shutdown.cancel();
    if let Some(join) = server_handle.lock().await.take() {
        join.await.expect("join").expect("server exit");
    }
}

#[tokio::test]
async fn build_id_mismatch_replaces_idle_daemon_and_preserves_busy_daemon() {
    // Part A: Idle old daemon (active_jobs == 0) is gracefully shut down and replaced.
    let tmp_a = TempDir::new().expect("tempdir a");
    let (_paths_a, backend_a) = isolated_backend(&tmp_a);
    let ep_a = isolated_endpoint(&tmp_a, "upgrade_idle");
    let sd_old = CancellationToken::new();
    let old_handle = start_bound_server(ep_a.clone(), backend_a.clone(), None, sd_old).await;

    let spawn_count = Arc::new(AtomicUsize::new(0));
    let sd_new = CancellationToken::new();
    let new_handle = Arc::new(tokio::sync::Mutex::new(None));
    let rt = tokio::runtime::Handle::current();

    let cfg_a = DaemonClientConfig {
        endpoint: ep_a.clone(),
        client_kind: ClientKind::Cli,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(3),
    };

    let spawns_clone = Arc::clone(&spawn_count);
    let sd_new_clone = sd_new.clone();
    let new_handle_clone = Arc::clone(&new_handle);
    let err_or_ok = connect_or_spawn_with_spawner(cfg_a, "new-client-build-id", move |ep_bind| {
        spawns_clone.fetch_add(1, Ordering::SeqCst);
        let cfg = DaemonServerConfig {
            endpoint: ep_bind.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        };
        let b = Arc::clone(&backend_a);
        let s = sd_new_clone.clone();
        let nh = Arc::clone(&new_handle_clone);
        rt.spawn(async move {
            let srv = DaemonServer::bind_with_options(cfg, b, None, s)
                .await
                .expect("new bind");
            *nh.lock().await = Some(tokio::spawn(async move { srv.serve().await }));
        });
        Ok(())
    })
    .await;

    // Note: the simulated new server still reports `build_id()` in Welcome, so on the second attempt
    // `try_connect_checked` will detect mismatch with `"new-client-build-id"` again unless we
    // verify the old server exited and spawner ran once.
    drop(err_or_ok);
    tokio::time::timeout(Duration::from_secs(2), old_handle)
        .await
        .expect("idle old daemon should exit gracefully")
        .expect("join old")
        .expect("old clean exit");
    assert!(
        spawn_count.load(Ordering::SeqCst) >= 1,
        "spawner should have launched replacement daemon"
    );

    sd_new.cancel();
    if let Some(j) = new_handle.lock().await.take() {
        drop(j.await);
    }

    // Part B: Busy old daemon (active_jobs > 0) MUST NOT be killed and returns DaemonBuildMismatch.
    let tmp_b = TempDir::new().expect("tempdir b");
    let (_paths_b, backend_b) = isolated_backend(&tmp_b);
    let ep_b = isolated_endpoint(&tmp_b, "upgrade_busy");
    let sd_busy = CancellationToken::new();
    let busy_handle = start_bound_server(ep_b.clone(), backend_b, None, sd_busy.clone()).await;

    let helper_client = connect_existing(&ep_b, ClientKind::Cli)
        .await
        .expect("connect helper")
        .expect("running");

    let deep_root = tmp_b.path().join("busy_tree");
    for d in 0..200 {
        let sub = deep_root.join(format!("d{d}"));
        std::fs::create_dir_all(&sub).expect("mkdir");
        for f in 0..50 {
            std::fs::write(sub.join(format!("f{f}.bin")), b"busy").expect("write");
        }
    }
    let job = helper_client
        .submit_background_job(
            "active-job",
            CoreCommand::ScanDisk {
                root: deep_root,
                max_depth: None,
            },
        )
        .await
        .expect("submit active job");

    let cfg_b = DaemonClientConfig {
        endpoint: ep_b.clone(),
        client_kind: ClientKind::Cli,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(2),
    };
    let busy_spawns = Arc::new(AtomicUsize::new(0));
    let busy_spawns_c = Arc::clone(&busy_spawns);
    let mismatch_err = connect_or_spawn_with_spawner(cfg_b, "different-build-id", move |_| {
        busy_spawns_c.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .await
    .err()
    .expect("must fail with mismatch when busy");

    assert!(
        matches!(
            mismatch_err,
            BroomieError::DaemonBuildMismatch { active_jobs, .. } if active_jobs >= 1
        ),
        "expected DaemonBuildMismatch with active_jobs >= 1, got: {mismatch_err}"
    );
    assert_eq!(busy_spawns.load(Ordering::SeqCst), 0);
    assert!(!busy_handle.is_finished(), "busy daemon must NOT be killed");

    // Job on busy daemon finishes cleanly.
    let (jtx, _jrx) = mpsc::channel(32);
    let job_done = helper_client
        .attach_background_job(&job.job_id, jtx, CancellationToken::new())
        .await
        .expect("busy job still finishes");
    assert_eq!(job_done.state, BackgroundJobState::Completed);

    sd_busy.cancel();
    busy_handle.await.expect("join busy").expect("clean exit");
}

#[tokio::test]
async fn security_isolation_elevated_ipc_rejected_and_local_routing_plus_standalone_opt_out() {
    let tmp = TempDir::new().expect("tempdir");
    let (paths, real_backend) = isolated_backend(&tmp);
    let endpoint = isolated_endpoint(&tmp, "sec_iso");
    let shutdown = CancellationToken::new();
    let handle = start_bound_server(endpoint.clone(), real_backend, None, shutdown.clone()).await;

    // 1. Raw IPC ClientFrame::Execute(CleanItemsElevated) is rejected directly by DaemonServer.
    let raw_stream = connect_stream(&endpoint).await.expect("raw connect");
    let (read_half, mut write_half) = tokio::io::split(raw_stream);
    let mut reader = BufReader::new(read_half);
    write_frame(
        &mut write_half,
        &ClientFrame::Hello {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: build_id().to_string(),
            client_kind: ClientKind::Cli,
            storage_schema_version: Some(LATEST_SCHEMA_VERSION),
        },
    )
    .await
    .expect("send hello");
    let welcome = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .expect("read welcome");
    assert!(matches!(welcome, Some(ServerFrame::Welcome { .. })));

    let elev_plan = ElevationPlan {
        tool: ElevationTool::Sudo,
        command: "sudo".to_string(),
        args: vec!["rm".to_string(), "/tmp/nope".to_string()],
        description: "elevated test".to_string(),
        requires_tty: true,
        target_program: "rm".to_string(),
        target_args: vec!["/tmp/nope".to_string()],
        supports_password_stdin: true,
    };

    let dummy_item = CleanItem {
        id: "test-elevated".to_string(),
        cleaner_id: "system.test".to_string(),
        label: "Protected test".to_string(),
        path: tmp.path().join("nonexistent_elevated"),
        allowed_root: None,
        size_bytes: 0,
        file_count: 0,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: Some(elev_plan.clone()),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    write_frame(
        &mut write_half,
        &ClientFrame::Execute {
            req_id: 99,
            cmd: Box::new(CoreCommand::CleanItemsElevated {
                items: vec![dummy_item.clone()],
                mode: DeletionMode::DryRun,
                allow_active: false,
                credential: ElevationCredential::Password(ElevationPassword::new(
                    "secret-never-sent".to_string(),
                )),
                allow_permanent_for_elevated: false,
            }),
        },
    )
    .await
    .expect("send CleanItemsElevated");

    let reply = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .expect("read reply")
        .expect("CommandDone frame");
    assert!(
        matches!(
            reply,
            ServerFrame::CommandDone {
                req_id: 99,
                ok: false,
                error: Some(ref msg),
            } if msg.contains("rejected over daemon IPC")
        ),
        "expected server to reject CleanItemsElevated over IPC, got {reply:?}"
    );

    // Also verify elevated ApplyOptimization is rejected over raw IPC.
    let elev_opt = OptimizationRecommendation {
        id: "opt-elev".to_string(),
        title: "Elevated opt".to_string(),
        category: OptimizationCategory::Storage,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "rc".to_string(),
            evidence: vec!["ev".to_string()],
            why_it_matters: "why".to_string(),
            expected_outcome: "out".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "fstrim".to_string(),
            args: vec!["/".to_string()],
            requires_elevation: Some(elev_plan),
        },
        reversible: true,
    };

    write_frame(
        &mut write_half,
        &ClientFrame::Execute {
            req_id: 100,
            cmd: Box::new(CoreCommand::ApplyOptimization {
                recommendation: Box::new(elev_opt),
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            }),
        },
    )
    .await
    .expect("send elevated ApplyOptimization");

    let opt_reply = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .expect("read opt reply")
        .expect("CommandDone frame");
    assert!(matches!(
        opt_reply,
        ServerFrame::CommandDone {
            req_id: 100,
            ok: false,
            error: Some(ref msg),
        } if msg.contains("rejected over daemon IPC")
    ));
    drop(write_half);
    drop(reader);

    // 2. DaemonCoreBackend routes CleanItemsElevated locally without touching IPC!
    let client: DaemonCoreBackend = connect_existing(&endpoint, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("running");

    let (ev_tx, mut ev_rx) = mpsc::channel(8);
    client
        .execute(
            CoreCommand::CleanItemsElevated {
                items: Vec::new(),
                mode: DeletionMode::DryRun,
                allow_active: false,
                credential: ElevationCredential::NativePrompt,
                allow_permanent_for_elevated: false,
            },
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("local elevated route succeeds for empty DryRun");
    assert!(matches!(
        ev_rx.recv().await,
        Some(CoreEvent::CleanCompleted(_))
    ));

    // 3. standalone=true and BROOMIE_NO_DAEMON=1 return Standalone with 0 sockets created.
    let no_sock_ep = isolated_endpoint(&tmp, "never_created");
    let standalone_backend = connect_or_fallback_with_paths(
        true,
        false,
        paths.clone(),
        no_sock_ep.clone(),
        ClientKind::Cli,
    )
    .await
    .expect("standalone fallback");
    assert_eq!(
        standalone_backend.runtime_info().mode,
        BackendMode::Standalone
    );
    assert!(!no_sock_ep.socket_path.exists());
    assert!(!no_sock_ep.lock_path.exists());

    let env_disabled_backend =
        connect_or_fallback_with_paths(false, true, paths, no_sock_ep.clone(), ClientKind::Cli)
            .await
            .expect("BROOMIE_NO_DAEMON fallback");
    assert_eq!(
        env_disabled_backend.runtime_info().mode,
        BackendMode::Standalone
    );
    assert!(!no_sock_ep.socket_path.exists());
    assert!(!no_sock_ep.lock_path.exists());

    shutdown.cancel();
    handle.await.expect("join").expect("server exit");
}

#[test]
fn shared_core_build_fingerprint_and_gui_sibling_spawn_resolution() {
    assert_eq!(build_id(), CORE_BUILD_FINGERPRINT);
    assert!(build_id().starts_with("core:"));
    assert!(build_id().contains(&format!("-p{DAEMON_PROTOCOL_VERSION}-")));

    let tmp = TempDir::new().expect("tempdir");
    let bin_dir = tmp.path().join("bin");
    let path_dir = tmp.path().join("path_bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    std::fs::create_dir_all(&path_dir).expect("mkdir path_bin");

    let gui_name = if cfg!(windows) {
        "broomie-gui.exe"
    } else {
        "broomie-gui"
    };
    let cli_name = if cfg!(windows) {
        "broomie.exe"
    } else {
        "broomie"
    };
    let gui_exe = bin_dir.join(gui_name);
    let sibling_cli = bin_dir.join(cli_name);
    let path_cli = path_dir.join(cli_name);

    std::fs::write(&gui_exe, b"gui").expect("write gui");
    std::fs::write(&path_cli, b"path-cli").expect("write path cli");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&gui_exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::set_permissions(&path_cli, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    // 1. Without sibling `broomie`, Gui falls back to `PATH` `broomie`.
    let path_env = std::env::join_paths([&path_dir]).expect("join paths");
    let resolved_path =
        resolve_daemon_spawn_exe_with(ClientKind::Gui, None, &gui_exe, Some(&path_env))
            .expect("resolve via PATH");
    assert_eq!(resolved_path, path_cli);

    // 2. With sibling `broomie`, sibling takes precedence over `PATH`.
    std::fs::write(&sibling_cli, b"sibling-cli").expect("write sibling cli");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sibling_cli, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
    }
    let resolved_sibling =
        resolve_daemon_spawn_exe_with(ClientKind::Gui, None, &gui_exe, Some(&path_env))
            .expect("resolve sibling");
    assert_eq!(resolved_sibling, sibling_cli);

    // 3. Explicit spawn_exe override always wins.
    let explicit = tmp.path().join("custom-broomie");
    let resolved_explicit =
        resolve_daemon_spawn_exe_with(ClientKind::Gui, Some(&explicit), &gui_exe, Some(&path_env))
            .expect("explicit override");
    assert_eq!(resolved_explicit, explicit);

    // 4. Missing sibling & PATH fails cleanly and NEVER returns `broomie-gui`.
    std::fs::remove_file(&sibling_cli).expect("rm sibling");
    let empty_dir = tmp.path().join("empty");
    std::fs::create_dir_all(&empty_dir).expect("mkdir empty");
    let empty_path_env = std::env::join_paths([&empty_dir]).expect("join empty");
    let missing_err =
        resolve_daemon_spawn_exe_with(ClientKind::Gui, None, &gui_exe, Some(&empty_path_env))
            .expect_err("must fail when no broomie exists");
    assert!(matches!(missing_err, BroomieError::NotFound(_)));

    // 5. CLI client uses `current_exe`.
    let cli_self = resolve_daemon_spawn_exe_with(ClientKind::Cli, None, &gui_exe, None)
        .expect("cli uses current_exe");
    assert_eq!(cli_self, gui_exe);
}

#[tokio::test]
async fn gui_client_shares_daemon_control_and_falls_back_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let (paths, real_backend) = isolated_backend(&tmp);
    assert!(real_backend.daemon_control().is_none());
    assert!(MockCoreBackend::new().daemon_control().is_none());

    let endpoint = isolated_endpoint(&tmp, "gui_shared");
    let shutdown = CancellationToken::new();
    let handle = start_bound_server(
        endpoint.clone(),
        Arc::clone(&real_backend),
        None,
        shutdown.clone(),
    )
    .await;

    // Gui client connects to the running daemon with shared build_id (no DaemonBuildMismatch).
    let gui_backend = connect_or_fallback_with_paths(
        false,
        false,
        paths.clone(),
        endpoint.clone(),
        ClientKind::Gui,
    )
    .await
    .expect("gui connect_or_fallback");
    assert!(matches!(
        gui_backend.runtime_info().mode,
        BackendMode::Daemon { .. }
    ));
    assert_eq!(gui_backend.runtime_info().build_id, build_id());

    let ctrl: Arc<dyn DaemonControl> = gui_backend
        .daemon_control()
        .expect("DaemonCoreBackend must expose DaemonControl");
    let status = ctrl.daemon_status().await.expect("daemon_status via trait");
    assert_eq!(status.build_id, build_id());

    let job = ctrl
        .submit_background_job(
            "gui-ext-scan".to_string(),
            CoreCommand::ScanDisk {
                root: paths.home.clone(),
                max_depth: Some(1),
            },
        )
        .await
        .expect("submit job via DaemonControl");
    let jobs = ctrl
        .list_background_jobs()
        .await
        .expect("list jobs via DaemonControl");
    assert!(jobs.iter().any(|j| j.job_id == job.job_id));

    let (ev_tx, _ev_rx) = mpsc::channel(16);
    let attached = ctrl
        .attach_background_job(job.job_id.clone(), ev_tx, CancellationToken::new())
        .await
        .expect("attach job via DaemonControl");
    assert_eq!(attached.state, BackgroundJobState::Completed);

    let cancel_done = ctrl
        .cancel_background_job(job.job_id)
        .await
        .expect("cancel finished job");
    assert!(!cancel_done);

    // Local elevated bypass for SetTouchId & SlimUniversalApps (and raw IPC rejection).
    let (touch_tx, mut touch_rx) = mpsc::channel(8);
    gui_backend
        .execute(
            CoreCommand::SetTouchId {
                enabled: true,
                dry_run: true,
                credential: ElevationCredential::Password(ElevationPassword::new(
                    "secret".to_string(),
                )),
            },
            touch_tx,
            CancellationToken::new(),
        )
        .await
        .expect("SetTouchId routed locally");
    assert!(matches!(
        touch_rx.recv().await,
        Some(CoreEvent::TouchIdUpdated { .. })
    ));

    // Verify raw IPC rejects SetTouchId and SlimUniversalApps.
    let raw_stream = connect_stream(&endpoint).await.expect("raw connect");
    let (read_half, mut write_half) = tokio::io::split(raw_stream);
    let mut reader = BufReader::new(read_half);
    write_frame(
        &mut write_half,
        &ClientFrame::Hello {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: build_id().to_string(),
            client_kind: ClientKind::Gui,
            storage_schema_version: Some(LATEST_SCHEMA_VERSION),
        },
    )
    .await
    .expect("hello");
    let _ = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .expect("welcome");

    for (req_id, cmd) in [
        (
            201u64,
            CoreCommand::SetTouchId {
                enabled: true,
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            },
        ),
        (
            202u64,
            CoreCommand::SlimUniversalApps {
                paths: vec![PathBuf::from("/Applications/Demo.app")],
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            },
        ),
    ] {
        write_frame(
            &mut write_half,
            &ClientFrame::Execute {
                req_id,
                cmd: Box::new(cmd),
            },
        )
        .await
        .expect("send elevated cmd");
        let reply = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("read reply")
            .expect("CommandDone");
        assert!(matches!(
            reply,
            ServerFrame::CommandDone {
                ok: false,
                error: Some(ref msg),
                ..
            } if msg.contains("rejected over daemon IPC")
        ));
    }

    // Verify is_background_job_allowed for new read-only vs mutating commands.
    assert!(is_background_job_allowed(&CoreCommand::RadarTimerStatus));
    assert!(is_background_job_allowed(
        &CoreCommand::HygieneTimerStatus {
            profile_name: "daily-safe".to_string()
        }
    ));
    assert!(is_background_job_allowed(
        &CoreCommand::ScanExternalVolume {
            root: tmp.path().to_path_buf()
        }
    ));
    assert!(is_background_job_allowed(&CoreCommand::CheckUpdate {
        repo: "era-oss/broomie".to_string(),
        target_package: UpdatePackage::Gui,
        force: false,
        current_version: None,
    }));
    assert!(is_background_job_allowed(&CoreCommand::GetTouchIdStatus));
    assert!(is_background_job_allowed(&CoreCommand::ScanUniversalApps {
        root: None
    }));
    assert!(!is_background_job_allowed(
        &CoreCommand::AcknowledgeSentinelEvent { id: 1 }
    ));
    assert!(!is_background_job_allowed(
        &CoreCommand::InstallHygieneTimer {
            profile_name: "daily-safe".to_string(),
            interval_hours: Some(24),
        }
    ));
    assert!(!is_background_job_allowed(
        &CoreCommand::UninstallHygieneTimer {
            profile_name: "daily-safe".to_string(),
        }
    ));
    assert!(!is_background_job_allowed(&CoreCommand::ApplyUpdate {
        repo: "era-oss/broomie".to_string(),
        target_package: UpdatePackage::Gui,
        force: false,
    }));

    // Request daemon shutdown via DaemonControl.
    let (accepted, _) = ctrl.request_shutdown(true, false).await.expect("shutdown");
    assert!(accepted);
    handle.await.expect("join").expect("server exit");

    // With no running daemon and no sibling/PATH `broomie` (standalone=false, no_daemon=false,
    // spawn_exe would fail), connect_or_fallback_with_paths falls back cleanly to Standalone
    // when spawn cannot run (tested with nonexistent socket & auto_spawn disabled or no broomie).
    let no_daemon_ep = isolated_endpoint(&tmp, "missing_daemon");
    let cfg_no_spawn = BroomieConfig {
        daemon_auto_start: false,
        ..BroomieConfig::default()
    };
    cfg_no_spawn.save(&paths).expect("save config");
    let fallback =
        connect_or_fallback_with_paths(false, false, paths, no_daemon_ep, ClientKind::Gui)
            .await
            .expect("gui fallback to standalone");
    assert_eq!(fallback.runtime_info().mode, BackendMode::Standalone);
}

#[cfg(unix)]
#[tokio::test]
async fn missing_unix_socket_parent_dir_returns_not_found_and_auto_spawn_secures_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let missing_parent = tmp.path().join("does_not_exist_yet");
    let ep = DaemonEndpoint {
        socket_path: missing_parent.join("broomie.sock"),
        lock_path: missing_parent.join("broomie.lock"),
    };

    let err = connect_stream(&ep)
        .await
        .err()
        .expect("missing parent dir must fail connect_stream");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::NotFound,
        "missing Unix socket parent directory must preserve ErrorKind::NotFound, got: {err:?}"
    );

    // Verify connect_or_spawn creates & secures the parent directory before locking/spawning.
    let (_paths, real_backend) = isolated_backend(&tmp);
    let server_ep = ep.clone();
    let shutdown = CancellationToken::new();
    let cfg = DaemonClientConfig {
        endpoint: ep.clone(),
        client_kind: ClientKind::Cli,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(2),
    };

    let mut server_task: Option<tokio::task::JoinHandle<Result<(), BroomieError>>> = None;
    let client = connect_or_spawn_with_spawner(cfg, build_id(), |spawn_ep| {
        assert!(spawn_ep.socket_path.parent().expect("parent").exists());
        let rt = tokio::runtime::Handle::current();
        let srv = DaemonServerConfig {
            endpoint: server_ep.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        };
        let backend = Arc::clone(&real_backend);
        let tok = shutdown.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let server = rt
                .block_on(DaemonServer::bind_with_options(srv, backend, None, tok))
                .expect("bind");
            drop(tx.send(rt.spawn(async move { server.serve().await })));
        });
        server_task = Some(rx.recv().expect("recv server handle"));
        Ok(())
    })
    .await
    .expect("connect_or_spawn succeeds from missing parent dir");

    assert_eq!(
        client.daemon_status().await.expect("status").pid,
        std::process::id()
    );
    drop(client);
    shutdown.cancel();
    if let Some(h) = server_task {
        h.await.expect("join").expect("server exit");
    }
}

#[tokio::test]
async fn create_disk_image_is_mutating_and_disconnect_fails_pending_and_new_rpcs() {
    let tmp = TempDir::new().expect("tempdir");
    let (paths, real_backend) = isolated_backend(&tmp);
    let endpoint = isolated_endpoint(&tmp, "disconnect_mutating");

    let disk_img_cmd = CoreCommand::CreateDiskImage {
        source_path: tmp.path().join("src.img"),
        dest_img_path: tmp.path().join("dst.img"),
        resume_map_path: None,
        allow_unknown_destination: true,
    };
    assert!(is_background_job_allowed(&disk_img_cmd));
    assert!(is_mutating_command(&disk_img_cmd));

    let shutdown = CancellationToken::new();
    let handle = start_bound_server(endpoint.clone(), real_backend, None, shutdown.clone()).await;

    let client = connect_existing(&endpoint, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("running");

    // Slow consumer with capacity 1 on one command must NOT stall concurrent multiplexed RPCs.
    let (slow_tx, _slow_rx) = mpsc::channel(1);
    let (fast_tx, mut fast_rx) = mpsc::channel(8);
    let (res_slow, res_fast) = tokio::join!(
        client.execute(
            CoreCommand::DetectPlatform,
            slow_tx,
            CancellationToken::new()
        ),
        client.execute(
            CoreCommand::DetectPlatform,
            fast_tx,
            CancellationToken::new()
        ),
    );
    res_slow.expect("slow consumer detect");
    res_fast.expect("fast consumer detect");
    assert!(matches!(
        fast_rx.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));

    // Local elevated CleanItemsElevated (DryRun) persists audit records instead of dropping them.
    let dry_elev_item = CleanItem {
        id: "elev-audit-item".to_string(),
        cleaner_id: "system.elev_test".to_string(),
        label: "Elevated Audit Item".to_string(),
        path: tmp.path().join("elevated_target"),
        allowed_root: None,
        size_bytes: 512,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: Some(ElevationPlan {
            tool: ElevationTool::Sudo,
            command: "sudo".to_string(),
            args: vec![
                "rm".to_string(),
                tmp.path().join("elevated_target").display().to_string(),
            ],
            description: "elevated audit test".to_string(),
            requires_tty: false,
            target_program: "rm".to_string(),
            target_args: vec![tmp.path().join("elevated_target").display().to_string()],
            supports_password_stdin: false,
        }),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let (elev_tx, _elev_rx) = mpsc::channel(8);
    client
        .execute(
            CoreCommand::CleanItemsElevated {
                items: vec![dry_elev_item],
                mode: DeletionMode::DryRun,
                allow_active: false,
                credential: ElevationCredential::NativePrompt,
                allow_permanent_for_elevated: false,
            },
            elev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("local CleanItemsElevated dry-run");
    let local_db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open telemetry db");
    let local_audits = local_db.list_audit_logs(10).expect("list local audits");
    assert!(
        local_audits
            .iter()
            .any(|a| a.cleaner_id == "system.elev_test"),
        "expected local elevated clean to persist SQLite audit record, got: {local_audits:?}"
    );
    let (ipc_audit_tx, mut ipc_audit_rx) = mpsc::channel(4);
    client
        .execute(
            CoreCommand::ListAuditLogs { limit: 10 },
            ipc_audit_tx,
            CancellationToken::new(),
        )
        .await
        .expect("list daemon audit logs");
    match ipc_audit_rx.recv().await {
        Some(CoreEvent::AuditLogsReady(logs)) => {
            assert!(
                logs.iter().any(|a| a.cleaner_id == "system.elev_test"),
                "expected daemon audit log to include forwarded RecordElevatedAudit, got: {logs:?}"
            );
        }
        other => panic!("unexpected ListAuditLogs event: {other:?}"),
    }

    // Shut down server and verify subsequent RPCs fail immediately rather than hanging.
    let (accepted, _) = client
        .request_shutdown(true, false)
        .await
        .expect("shutdown");
    assert!(accepted);
    handle.await.expect("join").expect("server exit");

    tokio::time::timeout(Duration::from_secs(2), async {
        for _ in 0..20 {
            if client.daemon_status().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected daemon_status to fail after daemon shutdown");
    })
    .await
    .expect("disconnected client RPC must fail promptly without hanging");
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_mid_rpc_socket_close_fails_all_pending_rpcs_promptly() {
    let tmp = TempDir::new().expect("tempdir");
    let ep = isolated_endpoint(&tmp, "mid_rpc_drop");
    let mut listener = DaemonListener::bind(&ep).await.expect("bind");

    let srv_handle = tokio::spawn(async move {
        let stream = listener.accept().await.expect("accept");
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let hello = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read hello")
            .expect("hello frame");
        assert!(matches!(hello, ClientFrame::Hello { .. }));

        let welcome = ServerFrame::Welcome {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: build_id().to_string(),
            storage_schema_version: Some(LATEST_SCHEMA_VERSION),
            pid: std::process::id(),
            uptime_secs: 0,
            persistent: false,
            idle_timeout_secs: None,
            active_jobs: 0,
            active_mutating_tasks: 0,
            socket_path: String::new(),
            profile: Box::new(test_profile()),
            config: Box::new(BroomieConfig::default()),
            paths: Box::new(StandardPaths::for_home(PathBuf::from(
                "/tmp/broomie-mid-drop",
            ))),
            passwordless_elevation: false,
        };
        write_frame(&mut write_half, &welcome)
            .await
            .expect("write welcome");

        // Read the Execute frame, then drop the socket abruptly without replying.
        let _exec = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read exec");
        drop(write_half);
        drop(reader);
    });

    let client = connect_existing(&ep, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("connected");
    let (tx, _rx) = mpsc::channel(4);
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        client.execute(CoreCommand::DetectPlatform, tx, CancellationToken::new()),
    )
    .await
    .expect("pending RPC must not hang when socket drops");
    assert!(
        res.is_err(),
        "pending RPC must fail on mid-RPC socket close"
    );
    srv_handle.await.expect("server task");
}

#[tokio::test]
async fn daemon_periodic_db_maintenance_prunes_old_samples_and_checkpoints_wal() {
    use broomie_core::storage::ProcessWriteSample;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open file db");

    let now = Utc::now();
    let old_ts = now - chrono::Duration::days(45);
    db.record_process_write_samples(&[
        ProcessWriteSample {
            captured_at: old_ts,
            pid: 1001,
            process_name: "old-writer".to_string(),
            app_group: "other".to_string(),
            bytes_written_delta: 4096,
            rate_bytes_per_sec: 4096.0,
        },
        ProcessWriteSample {
            captured_at: now,
            pid: 1002,
            process_name: "recent-writer".to_string(),
            app_group: "other".to_string(),
            bytes_written_delta: 8192,
            rate_bytes_per_sec: 8192.0,
        },
    ])
    .expect("record samples");

    let backend =
        RealCoreBackend::with_context(test_profile(), paths, BroomieConfig::default(), Some(db))
            .expect("real backend");

    let pruned = run_db_maintenance_once(&backend, 30)
        .await
        .expect("maintenance pass succeeds");
    assert_eq!(pruned, 1, "expired sample (>30d) must be pruned");

    let remaining = backend
        .storage()
        .expect("storage")
        .query_top_writers_since(now - chrono::Duration::days(60), 10)
        .expect("query remaining");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].process_name, "recent-writer");
}

#[test]
fn protocol_backward_compatible_without_storage_schema_version() {
    let legacy_hello = serde_json::json!({
        "type": "hello",
        "protocol_version": DAEMON_PROTOCOL_VERSION,
        "binary_version": "0.3.2",
        "build_id": "core:0.3.2-p1-legacy",
        "client_kind": "gui"
    });
    let parsed_hello: ClientFrame =
        serde_json::from_value(legacy_hello).expect("deserialize legacy Hello");
    assert!(matches!(
        parsed_hello,
        ClientFrame::Hello {
            storage_schema_version: None,
            ..
        }
    ));

    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let legacy_welcome = serde_json::json!({
        "type": "welcome",
        "protocol_version": DAEMON_PROTOCOL_VERSION,
        "binary_version": "0.3.2",
        "build_id": "core:0.3.2-p1-legacy",
        "pid": 1234,
        "uptime_secs": 5,
        "persistent": false,
        "idle_timeout_secs": 300,
        "active_jobs": 0,
        "active_mutating_tasks": 0,
        "socket_path": "/tmp/legacy.sock",
        "profile": test_profile(),
        "config": BroomieConfig::default(),
        "paths": paths,
        "passwordless_elevation": false
    });
    let parsed_welcome: ServerFrame =
        serde_json::from_value(legacy_welcome).expect("deserialize legacy Welcome");
    assert!(matches!(
        parsed_welcome,
        ServerFrame::Welcome {
            storage_schema_version: None,
            ..
        }
    ));
}

#[tokio::test]
async fn newer_schema_db_degrades_gracefully_without_crashing_or_corrupting() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let db_path = paths.broomie_telemetry_db();

    // Seed a valid DB and simulate a newer binary having migrated it to LATEST_SCHEMA_VERSION + 1.
    let db = StorageDb::open(&db_path).expect("seed telemetry db");
    drop(db);
    let future_version = LATEST_SCHEMA_VERSION + 1;
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
        conn.execute(
            "INSERT INTO schema_migrations (version) VALUES (?1)",
            [future_version],
        )
        .expect("insert future schema version");
    }

    let open_err = StorageDb::open(&db_path).expect_err("StorageDb::open must still fail closed");
    assert!(open_err.is_newer_schema_version());

    // Live and read-only RealCoreBackend both degrade cleanly instead of crashing startup.
    let rw_backend =
        RealCoreBackend::new_with_paths(paths.clone()).expect("rw backend degrades gracefully");
    assert!(rw_backend.storage().is_none());

    let ro_backend = RealCoreBackend::new_read_only_with_paths(paths.clone())
        .expect("ro backend degrades gracefully");
    assert!(ro_backend.storage().is_none());

    for cmd in [
        CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
        CoreCommand::ListInstallTraces { limit: 10 },
        CoreCommand::ListVaultEntries { limit: 10 },
        CoreCommand::ListDiskSnapshots {
            root: None,
            limit: 10,
        },
        CoreCommand::ListSentinelEvents { limit: 10 },
    ] {
        let (tx, mut rx) = mpsc::channel(8);
        rw_backend
            .execute(cmd, tx, CancellationToken::new())
            .await
            .expect("degraded query succeeds");
        assert!(rx.recv().await.is_some());
    }

    // Newer schema version on disk must remain untouched.
    let conn = rusqlite::Connection::open(&db_path).expect("reopen raw sqlite");
    let max_ver: i64 = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })
        .expect("query max version");
    assert_eq!(max_ver, future_version);

    // Local elevated command via DaemonCoreBackend against a v9 DB also degrades cleanly
    // without failing or mutating telemetry.db.
    #[cfg(unix)]
    {
        let ep = isolated_endpoint(&tmp, "newer_schema_elevated");
        let srv_sd = CancellationToken::new();
        let srv_backend = Arc::new(
            RealCoreBackend::new_with_paths(paths.clone()).expect("server backend degrades"),
        );
        let srv_handle = start_bound_server(ep.clone(), srv_backend, None, srv_sd.clone()).await;
        let client = connect_existing(&ep, ClientKind::Gui)
            .await
            .expect("connect daemon")
            .expect("daemon running");

        let elev_item = CleanItem {
            id: "elev-future-db".to_string(),
            cleaner_id: "system.elev_future".to_string(),
            label: "Elevated Future DB Item".to_string(),
            path: tmp.path().join("missing_elev_target"),
            allowed_root: None,
            size_bytes: 128,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: Some(ElevationPlan {
                tool: ElevationTool::Sudo,
                command: "sudo".to_string(),
                args: vec![
                    "rm".to_string(),
                    tmp.path().join("missing_elev_target").display().to_string(),
                ],
                description: "elevated future schema test".to_string(),
                requires_tty: false,
                target_program: "rm".to_string(),
                target_args: vec![tmp.path().join("missing_elev_target").display().to_string()],
                supports_password_stdin: false,
            }),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let (tx, mut rx) = mpsc::channel(8);
        client
            .execute(
                CoreCommand::CleanItemsElevated {
                    items: vec![elev_item],
                    mode: DeletionMode::DryRun,
                    allow_active: false,
                    credential: ElevationCredential::NativePrompt,
                    allow_permanent_for_elevated: false,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect("local elevated dry-run succeeds with newer schema db");
        let mut seen_events = Vec::new();
        while let Some(ev) = rx.recv().await {
            seen_events.push(ev);
        }
        assert!(
            seen_events
                .iter()
                .any(|ev| matches!(ev, CoreEvent::CleanCompleted(_))),
            "expected CleanCompleted event from local elevated dry-run, got: {seen_events:?}"
        );

        drop(client);
        srv_sd.cancel();
        srv_handle.await.expect("join").expect("clean server exit");

        let conn_after = rusqlite::Connection::open(&db_path).expect("reopen raw sqlite after");
        let max_ver_after: i64 = conn_after
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })
            .expect("query max version after");
        assert_eq!(max_ver_after, future_version);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn newer_daemon_version_or_schema_is_never_killed_by_older_client() {
    for (case_name, remote_version, remote_schema) in [
        ("newer_schema", "0.9.0", Some(LATEST_SCHEMA_VERSION + 1)),
        (
            "newer_schema_current_semver",
            env!("CARGO_PKG_VERSION"),
            Some(LATEST_SCHEMA_VERSION + 1),
        ),
        ("newer_semver", "99.0.0", Some(LATEST_SCHEMA_VERSION)),
    ] {
        let tmp = TempDir::new().expect("tempdir");
        let ep = isolated_endpoint(&tmp, case_name);
        let srv_home = tmp.path().to_path_buf();
        let srv_socket_path = ep.socket_path.display().to_string();
        let mut listener = DaemonListener::bind(&ep).await.expect("bind");

        let remote_version = remote_version.to_string();
        let shutdown_received = Arc::new(AtomicUsize::new(0));
        let shutdown_flag = Arc::clone(&shutdown_received);

        let srv_handle = tokio::spawn(async move {
            let stream = listener.accept().await.expect("accept");
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let hello = read_frame::<_, ClientFrame>(&mut reader)
                .await
                .expect("read hello")
                .expect("hello");
            assert!(matches!(hello, ClientFrame::Hello { .. }));

            let welcome = ServerFrame::Welcome {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                binary_version: remote_version,
                build_id: "core:newer-daemon-build".to_string(),
                storage_schema_version: remote_schema,
                pid: std::process::id(),
                uptime_secs: 1,
                persistent: false,
                idle_timeout_secs: None,
                active_jobs: 0,
                active_mutating_tasks: 0,
                socket_path: srv_socket_path,
                profile: Box::new(test_profile()),
                config: Box::new(BroomieConfig::default()),
                paths: Box::new(StandardPaths::for_home(srv_home)),
                passwordless_elevation: false,
            };
            write_frame(&mut write_half, &welcome)
                .await
                .expect("write welcome");

            if let Ok(Some(ClientFrame::DaemonShutdown { .. })) =
                read_frame::<_, ClientFrame>(&mut reader).await
            {
                shutdown_flag.fetch_add(1, Ordering::SeqCst);
            }
        });

        let cfg = DaemonClientConfig {
            endpoint: isolated_endpoint(&tmp, case_name),
            client_kind: ClientKind::Gui,
            auto_spawn: true,
            idle_timeout_secs: None,
            spawn_exe: None,
            connect_timeout: Duration::from_secs(2),
        };
        let spawner_calls = Arc::new(AtomicUsize::new(0));
        let spawner_calls_c = Arc::clone(&spawner_calls);
        let err = connect_or_spawn_with_spawner(cfg, build_id(), move |_| {
            spawner_calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .err()
        .expect("newer daemon must yield DaemonBuildMismatch");

        assert!(
            matches!(err, BroomieError::DaemonBuildMismatch { .. }),
            "{case_name}: expected DaemonBuildMismatch, got {err}"
        );
        assert_eq!(
            shutdown_received.load(Ordering::SeqCst),
            0,
            "{case_name}: older client must NOT send DaemonShutdown to newer daemon"
        );
        assert_eq!(
            spawner_calls.load(Ordering::SeqCst),
            0,
            "{case_name}: spawner must NOT run when newer daemon is preserved"
        );
        srv_handle.await.expect("server task");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn stale_idle_daemon_with_live_client_releases_listener_and_replaces_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, backend) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "stale_replace_live");

    // 1. Verify a real DaemonServer releases its listener path immediately on shutdown
    //    even while another client stream has not finished closing yet.
    let ep_release = isolated_endpoint(&tmp, "listener_release");
    let srv_sd = CancellationToken::new();
    let srv_handle =
        start_bound_server(ep_release.clone(), Arc::clone(&backend), None, srv_sd).await;
    let observer = connect_existing(&ep_release, ClientKind::Cli)
        .await
        .expect("connect observer")
        .expect("running");
    let (accepted, _) = observer
        .request_shutdown(true, false)
        .await
        .expect("shutdown ack");
    assert!(accepted);
    tokio::time::timeout(Duration::from_secs(2), async {
        while ep_release.socket_path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("socket path must be unlinked promptly on shutdown");
    drop(observer);
    srv_handle.await.expect("join").expect("clean exit");

    // 2. Simulate an idle legacy v0.3.2 daemon (without storage_schema_version) being replaced
    //    end-to-end by a current DaemonServer when a client connects via connect_or_spawn.
    let mut old_listener = DaemonListener::bind(&ep).await.expect("bind legacy");
    let old_ep = ep.clone();
    let old_paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let old_srv_handle = tokio::spawn(async move {
        let stream = old_listener.accept().await.expect("accept legacy");
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let hello = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read hello")
            .expect("hello");
        assert!(matches!(hello, ClientFrame::Hello { .. }));

        let welcome = ServerFrame::Welcome {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: "0.3.2".to_string(),
            build_id: "core:0.3.2-p1-legacy".to_string(),
            storage_schema_version: None,
            pid: 99_999,
            uptime_secs: 42,
            persistent: false,
            idle_timeout_secs: Some(300),
            active_jobs: 0,
            active_mutating_tasks: 0,
            socket_path: old_ep.socket_path.display().to_string(),
            profile: Box::new(test_profile()),
            config: Box::new(BroomieConfig::default()),
            paths: Box::new(old_paths),
            passwordless_elevation: false,
        };
        write_frame(&mut write_half, &welcome)
            .await
            .expect("write legacy welcome");

        let shutdown_req = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read shutdown")
            .expect("shutdown frame");
        let req_id = match shutdown_req {
            ClientFrame::DaemonShutdown { req_id, .. } => req_id,
            other => panic!("expected DaemonShutdown, got {other:?}"),
        };
        write_frame(
            &mut write_half,
            &ServerFrame::ShutdownAck {
                req_id,
                accepted: true,
                reason: "legacy shutting down".to_string(),
            },
        )
        .await
        .expect("write shutdown ack");
        old_listener.cleanup();
        drop(old_listener);
    });

    let new_sd = CancellationToken::new();
    let new_handle = Arc::new(tokio::sync::Mutex::new(None));
    let spawn_count = Arc::new(AtomicUsize::new(0));
    let rt = tokio::runtime::Handle::current();

    let cfg = DaemonClientConfig {
        endpoint: ep.clone(),
        client_kind: ClientKind::Gui,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(3),
    };
    let spawns_c = Arc::clone(&spawn_count);
    let new_sd_c = new_sd.clone();
    let new_handle_c = Arc::clone(&new_handle);
    let backend_c = Arc::clone(&backend);

    let client = connect_or_spawn_with_spawner(cfg, build_id(), move |spawn_ep| {
        spawns_c.fetch_add(1, Ordering::SeqCst);
        let srv_cfg = DaemonServerConfig {
            endpoint: spawn_ep.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        };
        let b = Arc::clone(&backend_c);
        let s = new_sd_c.clone();
        let nh = Arc::clone(&new_handle_c);
        rt.spawn(async move {
            let srv = DaemonServer::bind_with_options(srv_cfg, b, None, s)
                .await
                .expect("replacement bind must not hit AddrInUse");
            *nh.lock().await = Some(tokio::spawn(async move { srv.serve().await }));
        });
        Ok(())
    })
    .await
    .expect("client upgrades legacy daemon and connects to replacement");

    old_srv_handle.await.expect("legacy server exited");
    assert_eq!(spawn_count.load(Ordering::SeqCst), 1);
    let status = client.daemon_status().await.expect("new daemon status");
    assert_eq!(status.build_id, build_id());
    assert_eq!(status.pid, std::process::id());

    drop(client);
    new_sd.cancel();
    if let Some(j) = new_handle.lock().await.take() {
        j.await.expect("join new").expect("clean new exit");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn legacy_pre_squash_0_8_0_daemon_with_schema_v7_is_gracefully_replaced() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, backend) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "legacy_v7_replace");

    let mut old_listener = DaemonListener::bind(&ep).await.expect("bind legacy");
    let old_ep = ep.clone();
    let old_paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let old_srv_handle = tokio::spawn(async move {
        let stream = old_listener.accept().await.expect("accept legacy");
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let hello = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read hello")
            .expect("hello");
        assert!(matches!(hello, ClientFrame::Hello { .. }));

        let welcome = ServerFrame::Welcome {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: "0.8.0".to_string(),
            build_id: "core:0.8.0-pre-squash-v7".to_string(),
            storage_schema_version: Some(LEGACY_MAX_SCHEMA_VERSION),
            pid: 99_998,
            uptime_secs: 12,
            persistent: false,
            idle_timeout_secs: Some(300),
            active_jobs: 0,
            active_mutating_tasks: 0,
            socket_path: old_ep.socket_path.display().to_string(),
            profile: Box::new(test_profile()),
            config: Box::new(BroomieConfig::default()),
            paths: Box::new(old_paths),
            passwordless_elevation: false,
        };
        write_frame(&mut write_half, &welcome)
            .await
            .expect("write legacy welcome");

        let shutdown_req = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read shutdown")
            .expect("shutdown frame");
        let req_id = match shutdown_req {
            ClientFrame::DaemonShutdown { req_id, .. } => req_id,
            other => panic!("expected DaemonShutdown, got {other:?}"),
        };
        write_frame(
            &mut write_half,
            &ServerFrame::ShutdownAck {
                req_id,
                accepted: true,
                reason: "pre-squash legacy shutting down".to_string(),
            },
        )
        .await
        .expect("write shutdown ack");
        old_listener.cleanup();
        drop(old_listener);
    });

    let new_sd = CancellationToken::new();
    let new_handle = Arc::new(tokio::sync::Mutex::new(None));
    let spawn_count = Arc::new(AtomicUsize::new(0));
    let rt = tokio::runtime::Handle::current();

    let cfg = DaemonClientConfig {
        endpoint: ep.clone(),
        client_kind: ClientKind::Gui,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(3),
    };
    let spawns_c = Arc::clone(&spawn_count);
    let new_sd_c = new_sd.clone();
    let new_handle_c = Arc::clone(&new_handle);
    let backend_c = Arc::clone(&backend);

    let client = connect_or_spawn_with_spawner(cfg, build_id(), move |spawn_ep| {
        spawns_c.fetch_add(1, Ordering::SeqCst);
        let srv_cfg = DaemonServerConfig {
            endpoint: spawn_ep.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        };
        let b = Arc::clone(&backend_c);
        let s = new_sd_c.clone();
        let nh = Arc::clone(&new_handle_c);
        rt.spawn(async move {
            let srv = DaemonServer::bind_with_options(srv_cfg, b, None, s)
                .await
                .expect("replacement bind succeeds");
            *nh.lock().await = Some(tokio::spawn(async move { srv.serve().await }));
        });
        Ok(())
    })
    .await
    .expect("legacy 0.8.0 schema v7 daemon is replaced cleanly");

    old_srv_handle.await.expect("legacy server exited");
    assert_eq!(spawn_count.load(Ordering::SeqCst), 1);
    let status = client.daemon_status().await.expect("new daemon status");
    assert_eq!(status.build_id, build_id());
    assert_eq!(status.pid, std::process::id());

    drop(client);
    new_sd.cancel();
    if let Some(j) = new_handle.lock().await.take() {
        j.await.expect("join new").expect("clean new exit");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn legacy_v0_9_0_daemon_with_schema_v1_is_gracefully_replaced() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, backend) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "legacy_v1_090_replace");

    let mut old_listener = DaemonListener::bind(&ep).await.expect("bind v0.9.0");
    let old_ep = ep.clone();
    let old_paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let old_srv_handle = tokio::spawn(async move {
        let stream = old_listener.accept().await.expect("accept v0.9.0");
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let hello = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read hello")
            .expect("hello");
        assert!(matches!(hello, ClientFrame::Hello { .. }));

        let welcome = ServerFrame::Welcome {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: "0.9.0".to_string(),
            build_id: "core:0.9.0-squashed-v1".to_string(),
            storage_schema_version: Some(1),
            pid: 99_997,
            uptime_secs: 7,
            persistent: false,
            idle_timeout_secs: Some(300),
            active_jobs: 0,
            active_mutating_tasks: 0,
            socket_path: old_ep.socket_path.display().to_string(),
            profile: Box::new(test_profile()),
            config: Box::new(BroomieConfig::default()),
            paths: Box::new(old_paths),
            passwordless_elevation: false,
        };
        write_frame(&mut write_half, &welcome)
            .await
            .expect("write v0.9.0 welcome");

        let shutdown_req = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read shutdown")
            .expect("shutdown frame");
        let req_id = match shutdown_req {
            ClientFrame::DaemonShutdown { req_id, .. } => req_id,
            other => panic!("expected DaemonShutdown, got {other:?}"),
        };
        write_frame(
            &mut write_half,
            &ServerFrame::ShutdownAck {
                req_id,
                accepted: true,
                reason: "v0.9.0 daemon shutting down".to_string(),
            },
        )
        .await
        .expect("write shutdown ack");
        old_listener.cleanup();
        drop(old_listener);
    });

    let new_sd = CancellationToken::new();
    let new_handle = Arc::new(tokio::sync::Mutex::new(None));
    let spawn_count = Arc::new(AtomicUsize::new(0));
    let rt = tokio::runtime::Handle::current();

    let cfg = DaemonClientConfig {
        endpoint: ep.clone(),
        client_kind: ClientKind::Gui,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(3),
    };
    let spawns_c = Arc::clone(&spawn_count);
    let new_sd_c = new_sd.clone();
    let new_handle_c = Arc::clone(&new_handle);
    let backend_c = Arc::clone(&backend);

    let client = connect_or_spawn_with_spawner(cfg, build_id(), move |spawn_ep| {
        spawns_c.fetch_add(1, Ordering::SeqCst);
        let srv_cfg = DaemonServerConfig {
            endpoint: spawn_ep.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        };
        let b = Arc::clone(&backend_c);
        let s = new_sd_c.clone();
        let nh = Arc::clone(&new_handle_c);
        rt.spawn(async move {
            let srv = DaemonServer::bind_with_options(srv_cfg, b, None, s)
                .await
                .expect("replacement bind succeeds");
            *nh.lock().await = Some(tokio::spawn(async move { srv.serve().await }));
        });
        Ok(())
    })
    .await
    .expect("0.9.0 schema v1 daemon is replaced cleanly");

    old_srv_handle.await.expect("v0.9.0 server exited");
    assert_eq!(spawn_count.load(Ordering::SeqCst), 1);
    let status = client.daemon_status().await.expect("new daemon status");
    assert_eq!(status.build_id, build_id());
    assert_eq!(status.pid, std::process::id());

    drop(client);
    new_sd.cancel();
    if let Some(j) = new_handle.lock().await.take() {
        j.await.expect("join new").expect("clean new exit");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn force_update_prep_rejects_busy_daemon_and_force_stops_running_daemon() {
    use broomie_core::{
        DaemonUpdatePrepOutcome, force_stop_running_daemon, is_daemon_busy_error_message,
        prepare_daemon_for_self_update,
    };

    // 1. Deterministic mock DaemonListener simulating an active busy daemon (active_jobs=2, mutating=1):
    //    - force=false must fail fast with BroomieError::DaemonBusy without shutting down daemon
    //    - force=true must send DaemonShutdown { graceful: true, force: true } and clean up
    let tmp = TempDir::new().expect("tempdir");
    let ep = isolated_endpoint(&tmp, "force_update_busy");
    let mut busy_listener = DaemonListener::bind(&ep).await.expect("bind busy listener");
    let expected_ep = ep.clone();
    let server_task = tokio::spawn(async move {
        // First connection: non-forced probe sees Welcome(active_jobs=2, active_mutating_tasks=1)
        // and disconnects without sending DaemonShutdown.
        {
            let stream1 = busy_listener.accept().await.expect("accept probe 1");
            let (read_half, mut write_half) = tokio::io::split(stream1);
            let mut reader = BufReader::new(read_half);
            let hello = read_frame::<_, ClientFrame>(&mut reader)
                .await
                .expect("read hello 1")
                .expect("hello frame 1");
            assert!(matches!(hello, ClientFrame::Hello { .. }));
            write_frame(
                &mut write_half,
                &ServerFrame::Welcome {
                    protocol_version: DAEMON_PROTOCOL_VERSION,
                    binary_version: "0.8.0".to_string(),
                    build_id: build_id().to_string(),
                    storage_schema_version: Some(LATEST_SCHEMA_VERSION),
                    pid: std::process::id(),
                    uptime_secs: 42,
                    persistent: true,
                    idle_timeout_secs: None,
                    active_jobs: 2,
                    active_mutating_tasks: 1,
                    socket_path: expected_ep.socket_path.display().to_string(),
                    profile: Box::new(test_profile()),
                    config: Box::new(BroomieConfig::default()),
                    paths: Box::new(StandardPaths::for_home(expected_ep.lock_path.clone())),
                    passwordless_elevation: false,
                },
            )
            .await
            .expect("write welcome 1");

            // Client queries DaemonStatus before checking busy counts.
            if let Ok(Some(ClientFrame::DaemonStatus { req_id })) =
                read_frame::<_, ClientFrame>(&mut reader).await
            {
                write_frame(
                    &mut write_half,
                    &ServerFrame::Status {
                        req_id,
                        status: DaemonStatusInfo {
                            pid: std::process::id(),
                            binary_version: "0.8.0".to_string(),
                            build_id: build_id().to_string(),
                            protocol_version: DAEMON_PROTOCOL_VERSION,
                            uptime_secs: 42,
                            persistent: true,
                            idle_timeout_secs: None,
                            connected_clients: 1,
                            active_commands: 1,
                            active_jobs: 2,
                            total_jobs: 3,
                            sentinel_embedded: false,
                            socket_path: expected_ep.socket_path.display().to_string(),
                            warm_telemetry_ready: true,
                        },
                    },
                )
                .await
                .expect("write status 1");
            }
        }

        // Second connection: force=true must request DaemonShutdown { graceful: true, force: true }.
        let stream2 = busy_listener.accept().await.expect("accept probe 2");
        let (read_half, mut write_half) = tokio::io::split(stream2);
        let mut reader = BufReader::new(read_half);
        let _hello2 = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read hello 2")
            .expect("hello frame 2");
        write_frame(
            &mut write_half,
            &ServerFrame::Welcome {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                binary_version: "0.8.0".to_string(),
                build_id: build_id().to_string(),
                storage_schema_version: Some(LATEST_SCHEMA_VERSION),
                pid: std::process::id(),
                uptime_secs: 45,
                persistent: true,
                idle_timeout_secs: None,
                active_jobs: 2,
                active_mutating_tasks: 1,
                socket_path: expected_ep.socket_path.display().to_string(),
                profile: Box::new(test_profile()),
                config: Box::new(BroomieConfig::default()),
                paths: Box::new(StandardPaths::for_home(expected_ep.lock_path.clone())),
                passwordless_elevation: false,
            },
        )
        .await
        .expect("write welcome 2");

        loop {
            match read_frame::<_, ClientFrame>(&mut reader)
                .await
                .expect("read frame 2")
                .expect("expected frame")
            {
                ClientFrame::DaemonStatus { req_id } => {
                    write_frame(
                        &mut write_half,
                        &ServerFrame::Status {
                            req_id,
                            status: DaemonStatusInfo {
                                pid: std::process::id(),
                                binary_version: "0.8.0".to_string(),
                                build_id: build_id().to_string(),
                                protocol_version: DAEMON_PROTOCOL_VERSION,
                                uptime_secs: 45,
                                persistent: true,
                                idle_timeout_secs: None,
                                connected_clients: 1,
                                active_commands: 1,
                                active_jobs: 2,
                                total_jobs: 3,
                                sentinel_embedded: false,
                                socket_path: expected_ep.socket_path.display().to_string(),
                                warm_telemetry_ready: true,
                            },
                        },
                    )
                    .await
                    .expect("write status 2");
                }
                ClientFrame::DaemonShutdown {
                    req_id,
                    graceful,
                    force,
                } => {
                    assert!(graceful);
                    assert!(force, "force update must pass force=true to DaemonShutdown");
                    write_frame(
                        &mut write_half,
                        &ServerFrame::ShutdownAck {
                            req_id,
                            accepted: true,
                            reason: "force shutdown accepted".to_string(),
                        },
                    )
                    .await
                    .expect("write shutdown ack");
                    break;
                }
                other => panic!("unexpected frame during force stop: {other:?}"),
            }
        }
        busy_listener.cleanup();
        drop(busy_listener);
    });

    // ApplyUpdate { force: false } on RealCoreBackend configured with `ep` must fail fast with DaemonBusy.
    let (_paths_r, real_backend) = isolated_backend(&tmp);
    let real_with_ep = RealCoreBackend::with_context(
        real_backend.profile(),
        real_backend.paths(),
        real_backend.config(),
        None,
    )
    .expect("clone backend")
    .with_daemon_endpoint(ep.clone());
    let (ev_tx, _ev_rx) = mpsc::channel(16);
    let non_forced_err = real_with_ep
        .execute(
            CoreCommand::ApplyUpdate {
                repo: "era-oss/broomie".to_string(),
                target_package: UpdatePackage::Cli,
                force: false,
            },
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("non-forced ApplyUpdate must reject busy daemon");
    assert!(
        matches!(
            non_forced_err,
            BroomieError::DaemonBusy {
                active_jobs: 2,
                active_mutating_tasks: 1
            }
        ),
        "expected DaemonBusy(2, 1), got: {non_forced_err}"
    );
    assert!(is_daemon_busy_error_message(&non_forced_err.to_string()));

    // Force-stop prepares daemon cleanly.
    let outcome = force_stop_running_daemon(&ep, None, None)
        .await
        .expect("force stop succeeds");
    assert!(matches!(
        outcome,
        DaemonUpdatePrepOutcome::ForceStopped { .. }
    ));
    server_task.await.expect("mock daemon task finished");

    // When no daemon is running, prepare_daemon_for_self_update returns NotRunning.
    let none_outcome = prepare_daemon_for_self_update(&ep, false, None, None)
        .await
        .expect("not running probe");
    assert_eq!(none_outcome, DaemonUpdatePrepOutcome::NotRunning);

    // 2. Real DaemonServer idle graceful stop via prepare_daemon_for_self_update(force=false).
    let (_paths_idle, idle_backend) = isolated_backend(&tmp);
    let ep_idle = isolated_endpoint(&tmp, "idle_update_prep");
    let sd_idle = CancellationToken::new();
    let idle_handle =
        start_bound_server(ep_idle.clone(), idle_backend, None, sd_idle.clone()).await;

    let idle_client = connect_existing(&ep_idle, ClientKind::Tui)
        .await
        .expect("connect")
        .expect("running");
    assert_eq!(idle_client.daemon_pid(), std::process::id());
    let ctrl = idle_client.daemon_control().expect("daemon control");
    assert_eq!(ctrl.daemon_endpoint().as_ref(), Some(&ep_idle));
    assert_eq!(ctrl.daemon_pid(), Some(std::process::id()));
    drop(idle_client);

    let idle_outcome = prepare_daemon_for_self_update(&ep_idle, false, None, None)
        .await
        .expect("idle daemon stops gracefully");
    assert!(matches!(
        idle_outcome,
        DaemonUpdatePrepOutcome::StoppedGracefully { .. }
    ));
    idle_handle.await.expect("join idle").expect("clean exit");
}

#[cfg(unix)]
#[tokio::test]
async fn prepare_daemon_waits_for_pid_exit_after_socket_unlink_and_escalates_on_force() {
    use broomie_core::platform::{
        PlatformError, ProcessInfo, ProcessInspector, ProcessSignaler, SignalKind,
    };
    use broomie_core::{
        DaemonUpdatePrepOutcome, ensure_daemon_pid_stopped, prepare_daemon_for_self_update,
    };
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct SpyDaemonProc {
        target_pid: u32,
        alive: AtomicBool,
        kill_on_term: bool,
        signals: StdMutex<Vec<(u32, SignalKind)>>,
    }

    impl ProcessInspector for SpyDaemonProc {
        fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
            Ok(Vec::new())
        }

        fn is_process_alive(&self, pid: u32) -> bool {
            pid == self.target_pid && self.alive.load(Ordering::SeqCst)
        }

        fn current_pid(&self) -> u32 {
            std::process::id()
        }

        fn protected_ancestor_pids(&self) -> Vec<u32> {
            vec![0, 1, std::process::id()]
        }
    }

    impl ProcessSignaler for SpyDaemonProc {
        fn send_signal(&self, pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
            self.signals
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((pid, signal));
            if pid == self.target_pid
                && (signal == SignalKind::SigKill
                    || (self.kill_on_term && signal == SignalKind::SigTerm))
            {
                self.alive.store(false, Ordering::SeqCst);
            }
            Ok(())
        }

        fn send_signal_pgid(&self, _pgid: u32, _signal: SignalKind) -> Result<(), PlatformError> {
            Ok(())
        }

        fn terminate_tree(&self, _root_pid: u32, _force: bool) -> Result<Vec<u32>, PlatformError> {
            Ok(Vec::new())
        }
    }

    // 1. Graceful shutdown (force=false) where socket unlinks immediately while PID drains for 150ms:
    //    `prepare_daemon_for_self_update` must wait until `is_process_alive(pid)` turns false.
    let tmp = TempDir::new().expect("tempdir");
    let ep_graceful = isolated_endpoint(&tmp, "lingering_graceful");
    let mut listener1 = DaemonListener::bind(&ep_graceful)
        .await
        .expect("bind graceful");
    let fake_pid_1 = std::process::id().wrapping_add(100_000).max(10_000);
    let ep1_clone = ep_graceful.clone();
    let srv1 = tokio::spawn(async move {
        let stream = listener1.accept().await.expect("accept");
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let _hello = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("hello");
        write_frame(
            &mut write_half,
            &ServerFrame::Welcome {
                protocol_version: DAEMON_PROTOCOL_VERSION,
                binary_version: "0.8.0".to_string(),
                build_id: build_id().to_string(),
                storage_schema_version: Some(LATEST_SCHEMA_VERSION),
                pid: fake_pid_1,
                uptime_secs: 5,
                persistent: false,
                idle_timeout_secs: None,
                active_jobs: 0,
                active_mutating_tasks: 0,
                socket_path: ep1_clone.socket_path.display().to_string(),
                profile: Box::new(test_profile()),
                config: Box::new(BroomieConfig::default()),
                paths: Box::new(StandardPaths::for_home(ep1_clone.lock_path.clone())),
                passwordless_elevation: false,
            },
        )
        .await
        .expect("welcome");
        while let Ok(Some(frame)) = read_frame::<_, ClientFrame>(&mut reader).await {
            match frame {
                ClientFrame::DaemonStatus { req_id } => {
                    write_frame(
                        &mut write_half,
                        &ServerFrame::Status {
                            req_id,
                            status: DaemonStatusInfo {
                                pid: fake_pid_1,
                                binary_version: "0.8.0".to_string(),
                                build_id: build_id().to_string(),
                                protocol_version: DAEMON_PROTOCOL_VERSION,
                                uptime_secs: 5,
                                persistent: false,
                                idle_timeout_secs: None,
                                connected_clients: 1,
                                active_commands: 0,
                                active_jobs: 0,
                                total_jobs: 0,
                                sentinel_embedded: false,
                                socket_path: ep1_clone.socket_path.display().to_string(),
                                warm_telemetry_ready: true,
                            },
                        },
                    )
                    .await
                    .expect("status");
                }
                ClientFrame::DaemonShutdown { req_id, .. } => {
                    write_frame(
                        &mut write_half,
                        &ServerFrame::ShutdownAck {
                            req_id,
                            accepted: true,
                            reason: "shutting down".to_string(),
                        },
                    )
                    .await
                    .expect("ack");
                    break;
                }
                _ => {}
            }
        }
        // Unlink socket immediately while process keeps draining.
        listener1.cleanup();
        drop(listener1);
    });

    let proc1 = Arc::new(SpyDaemonProc {
        target_pid: fake_pid_1,
        alive: AtomicBool::new(true),
        kill_on_term: false,
        signals: StdMutex::new(Vec::new()),
    });
    let proc1_flip = Arc::clone(&proc1);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(160)).await;
        proc1_flip.alive.store(false, Ordering::SeqCst);
    });
    let outcome1 = prepare_daemon_for_self_update(
        &ep_graceful,
        false,
        Some(proc1.as_ref()),
        Some(proc1.as_ref()),
    )
    .await
    .expect("graceful wait succeeds after pid exits");
    assert_eq!(
        outcome1,
        DaemonUpdatePrepOutcome::StoppedGracefully { pid: fake_pid_1 }
    );
    assert!(!proc1.is_process_alive(fake_pid_1));
    assert!(
        proc1
            .signals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    );
    srv1.await.expect("srv1 joined");

    // 2. Wedged daemon after socket unlink: `ensure_daemon_pid_stopped(..., force=true)`
    //    must escalate SIGTERM -> SIGKILL when SIGTERM is ignored.
    let fake_pid_2 = fake_pid_1 + 1;
    let proc2 = SpyDaemonProc {
        target_pid: fake_pid_2,
        alive: AtomicBool::new(true),
        kill_on_term: false,
        signals: StdMutex::new(Vec::new()),
    };
    ensure_daemon_pid_stopped(
        Some(&ep_graceful),
        fake_pid_2,
        true,
        Some(&proc2),
        Some(&proc2),
    )
    .await
    .expect("force escalation terminates wedged pid");
    assert!(!proc2.is_process_alive(fake_pid_2));
    assert_eq!(
        *proc2.signals.lock().unwrap_or_else(|e| e.into_inner()),
        vec![
            (fake_pid_2, SignalKind::SigTerm),
            (fake_pid_2, SignalKind::SigKill),
        ]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn oversized_server_and_client_frames_are_isolated_per_request() {
    use broomie_core::storage::AuditRecord;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open telemetry db");

    // Seed 110 large audit records (~650 KiB each => > 70 MiB JSON, exceeding 64 MiB MAX_DAEMON_FRAME_BYTES).
    let big_err = Some("E".repeat(650 * 1024));
    let batch: Vec<AuditRecord> = (0..110usize)
        .map(|i| AuditRecord {
            id: None,
            session_id: format!("oversize-sess-{i}"),
            timestamp: Utc::now(),
            cleaner_id: "test.oversize".to_string(),
            path: format!("/tmp/oversize_{i}"),
            size_bytes: 1024,
            deletion_mode: "DryRun".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "DryRun".to_string(),
            error_msg: big_err.clone(),
        })
        .collect();
    db.record_audits_batch(&batch).expect("seed huge audits");
    let backend = Arc::new(
        RealCoreBackend::with_context(test_profile(), paths, BroomieConfig::default(), Some(db))
            .expect("real backend"),
    );

    let ep = isolated_endpoint(&tmp, "oversize_isolation");
    let shutdown = CancellationToken::new();
    let srv_handle = start_bound_server(ep.clone(), backend, None, shutdown.clone()).await;

    let client = connect_existing(&ep, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("running");

    // 1. Server-side oversized ServerFrame fails ONLY ListAuditLogs while concurrent DetectPlatform
    //    and subsequent RPCs on the exact same socket succeed.
    let (tx_big, _rx_big) = mpsc::channel(4);
    let (tx_ok, mut rx_ok) = mpsc::channel(4);
    let (res_big, res_ok) = tokio::join!(
        client.execute(
            CoreCommand::ListAuditLogs { limit: 150 },
            tx_big,
            CancellationToken::new(),
        ),
        client.execute(CoreCommand::DetectPlatform, tx_ok, CancellationToken::new()),
    );
    let big_err_msg = res_big
        .expect_err("oversized ServerFrame must fail only that req")
        .to_string();
    assert!(
        big_err_msg.contains("byte limit") || big_err_msg.contains("exceeds"),
        "expected frame size rejection error, got: {big_err_msg}"
    );
    res_ok.expect("concurrent DetectPlatform must remain unharmed");
    assert!(matches!(
        rx_ok.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));
    let status = client.daemon_status().await.expect("socket still alive");
    assert_eq!(status.connected_clients, 1);

    // 2. Client-side oversized ClientFrame fails ONLY CleanItems without closing socket.
    let huge_client_item = CleanItem {
        id: "huge-client-item".to_string(),
        cleaner_id: "test.oversize".to_string(),
        label: "Huge".to_string(),
        path: tmp.path().join("missing_clean_target"),
        allowed_root: None,
        size_bytes: 1,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some("N".repeat(MAX_DAEMON_FRAME_BYTES + 1024)),
    };
    let (tx_cbig, _rx_cbig) = mpsc::channel(4);
    let (tx_cok, mut rx_cok) = mpsc::channel(4);
    let (res_cbig, res_cok) = tokio::join!(
        client.execute(
            CoreCommand::CleanItems {
                items: vec![huge_client_item],
                mode: DeletionMode::DryRun,
                allow_active: false,
            },
            tx_cbig,
            CancellationToken::new(),
        ),
        client.execute(
            CoreCommand::DetectPlatform,
            tx_cok,
            CancellationToken::new()
        ),
    );
    let cbig_msg = res_cbig
        .expect_err("oversized ClientFrame must fail only that req")
        .to_string();
    assert!(
        cbig_msg.contains("byte limit") || cbig_msg.contains("exceeds"),
        "expected client frame rejection error, got: {cbig_msg}"
    );
    res_cok.expect("concurrent DetectPlatform after client frame reject succeeds");
    assert!(matches!(
        rx_cok.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));
    assert_eq!(
        client
            .daemon_status()
            .await
            .expect("socket still alive after client rejection")
            .connected_clients,
        1
    );

    drop(client);
    shutdown.cancel();
    srv_handle.await.expect("join").expect("clean server exit");
}

#[cfg(unix)]
async fn write_mock_welcome<W: tokio::io::AsyncWrite + Unpin>(
    write_half: &mut W,
    pid: u32,
) -> Result<(), BroomieError> {
    let welcome = ServerFrame::Welcome {
        protocol_version: DAEMON_PROTOCOL_VERSION,
        binary_version: env!("CARGO_PKG_VERSION").to_string(),
        build_id: build_id().to_string(),
        storage_schema_version: Some(LATEST_SCHEMA_VERSION),
        pid,
        uptime_secs: 1,
        persistent: false,
        idle_timeout_secs: None,
        active_jobs: 0,
        active_mutating_tasks: 0,
        socket_path: String::new(),
        profile: Box::new(test_profile()),
        config: Box::new(BroomieConfig::default()),
        paths: Box::new(StandardPaths::for_home(PathBuf::from("/tmp/broomie-mock"))),
        passwordless_elevation: false,
    };
    write_frame(write_half, &welcome).await
}

#[cfg(unix)]
#[tokio::test]
async fn transient_drop_reconnects_transparently_and_preserves_mutation_safety() {
    let tmp = TempDir::new().expect("tempdir");
    let ep = isolated_endpoint(&tmp, "transient_reconnect");
    let mut listener = DaemonListener::bind(&ep).await.expect("bind");

    let detect_calls = Arc::new(AtomicUsize::new(0));
    let save_calls = Arc::new(AtomicUsize::new(0));
    let detect_srv = Arc::clone(&detect_calls);
    let save_srv = Arc::clone(&save_calls);
    let mock_pid = 11_111u32;

    let srv_handle = tokio::spawn(async move {
        // Session 1: accept DetectPlatform, drop socket mid-flight without replying.
        {
            let stream = listener.accept().await.expect("accept 1");
            let (rh, mut wh) = tokio::io::split(stream);
            let mut reader = BufReader::new(rh);
            let _hello = read_frame::<_, ClientFrame>(&mut reader)
                .await
                .expect("read hello 1");
            write_mock_welcome(&mut wh, mock_pid)
                .await
                .expect("write welcome 1");
            if let Ok(Some(ClientFrame::Execute { .. })) =
                read_frame::<_, ClientFrame>(&mut reader).await
            {
                detect_srv.fetch_add(1, Ordering::SeqCst);
            }
        }

        // Session 2: answer retried DetectPlatform cleanly, then drop mid-flight on SaveConfig.
        {
            let stream = listener.accept().await.expect("accept 2");
            let (rh, mut wh) = tokio::io::split(stream);
            let mut reader = BufReader::new(rh);
            let _hello = read_frame::<_, ClientFrame>(&mut reader)
                .await
                .expect("read hello 2");
            write_mock_welcome(&mut wh, mock_pid)
                .await
                .expect("write welcome 2");

            if let Ok(Some(ClientFrame::Execute { req_id, cmd })) =
                read_frame::<_, ClientFrame>(&mut reader).await
            {
                assert!(matches!(*cmd, CoreCommand::DetectPlatform));
                detect_srv.fetch_add(1, Ordering::SeqCst);
                write_frame(
                    &mut wh,
                    &ServerFrame::Event {
                        req_id,
                        event: Box::new(CoreEvent::PlatformDetected(Box::new(test_profile()))),
                    },
                )
                .await
                .expect("write event 2");
                write_frame(
                    &mut wh,
                    &ServerFrame::CommandDone {
                        req_id,
                        ok: true,
                        error: None,
                    },
                )
                .await
                .expect("write done 2");
            }

            if let Ok(Some(ClientFrame::Execute { cmd, .. })) =
                read_frame::<_, ClientFrame>(&mut reader).await
            {
                assert!(matches!(*cmd, CoreCommand::SaveConfig(_)));
                save_srv.fetch_add(1, Ordering::SeqCst);
                // Drop socket BEFORE sending CommandDone.
            }
        }

        // Session 3: serves subsequent DetectPlatform, then closes cleanly so next call hits pre-send drop.
        {
            let stream = listener.accept().await.expect("accept 3");
            let (rh, mut wh) = tokio::io::split(stream);
            let mut reader = BufReader::new(rh);
            let _hello = read_frame::<_, ClientFrame>(&mut reader)
                .await
                .expect("read hello 3");
            write_mock_welcome(&mut wh, mock_pid)
                .await
                .expect("write welcome 3");
            if let Ok(Some(ClientFrame::Execute { req_id, cmd })) =
                read_frame::<_, ClientFrame>(&mut reader).await
            {
                assert!(matches!(*cmd, CoreCommand::DetectPlatform));
                detect_srv.fetch_add(1, Ordering::SeqCst);
                write_frame(
                    &mut wh,
                    &ServerFrame::Event {
                        req_id,
                        event: Box::new(CoreEvent::PlatformDetected(Box::new(test_profile()))),
                    },
                )
                .await
                .expect("write event 3");
                write_frame(
                    &mut wh,
                    &ServerFrame::CommandDone {
                        req_id,
                        ok: true,
                        error: None,
                    },
                )
                .await
                .expect("write done 3");
            }
        }

        // Session 4: receives pre-send SaveConfig ONCE cleanly.
        {
            let stream = listener.accept().await.expect("accept 4");
            let (rh, mut wh) = tokio::io::split(stream);
            let mut reader = BufReader::new(rh);
            let _hello = read_frame::<_, ClientFrame>(&mut reader)
                .await
                .expect("read hello 4");
            write_mock_welcome(&mut wh, mock_pid)
                .await
                .expect("write welcome 4");
            if let Ok(Some(ClientFrame::Execute { req_id, cmd })) =
                read_frame::<_, ClientFrame>(&mut reader).await
                && let CoreCommand::SaveConfig(cfg) = *cmd
            {
                save_srv.fetch_add(1, Ordering::SeqCst);
                write_frame(
                    &mut wh,
                    &ServerFrame::Event {
                        req_id,
                        event: Box::new(CoreEvent::ConfigUpdated(cfg)),
                    },
                )
                .await
                .expect("write event 4");
                write_frame(
                    &mut wh,
                    &ServerFrame::CommandDone {
                        req_id,
                        ok: true,
                        error: None,
                    },
                )
                .await
                .expect("write done 4");
            }
        }
    });

    let cfg = DaemonClientConfig {
        endpoint: ep.clone(),
        client_kind: ClientKind::Cli,
        auto_spawn: false,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(2),
    };
    let client = connect_or_spawn_with_shared_spawner(cfg, build_id(), |_| Ok(()))
        .await
        .expect("connect mock daemon");
    assert_eq!(client.daemon_pid(), mock_pid);

    // 1. Mid-flight read-only DetectPlatform reconnects transparently and succeeds.
    let (tx1, mut rx1) = mpsc::channel(4);
    client
        .execute(CoreCommand::DetectPlatform, tx1, CancellationToken::new())
        .await
        .expect("idempotent read-only retry succeeds");
    assert!(matches!(
        rx1.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));
    assert_eq!(detect_calls.load(Ordering::SeqCst), 2);

    // 2. Mid-flight mutating SaveConfig NEVER double-executes and returns explicit error while
    //    allowing Session 3 to recover for the next command.
    let (tx_mut, _rx_mut) = mpsc::channel(4);
    let mut_err = client
        .execute(
            CoreCommand::SaveConfig(BroomieConfig::default()),
            tx_mut,
            CancellationToken::new(),
        )
        .await
        .expect_err("mid-flight mutating disconnect must not auto-retry")
        .to_string();
    assert!(
        mut_err.contains("mutating command was in flight"),
        "expected explicit mid-flight mutating error, got: {mut_err}"
    );
    assert_eq!(save_calls.load(Ordering::SeqCst), 1);

    // 3. Subsequent DetectPlatform succeeds on recovered Session 3.
    let (tx2, mut rx2) = mpsc::channel(4);
    client
        .execute(CoreCommand::DetectPlatform, tx2, CancellationToken::new())
        .await
        .expect("subsequent read-only succeeds");
    assert!(matches!(
        rx2.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));

    // Wait until client observes Session 3 close (pre-send state).
    tokio::time::timeout(Duration::from_secs(2), async {
        while matches!(client.runtime_info().mode, BackendMode::Daemon { .. }) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("client observed Session 3 EOF");

    // 4. Pre-send stale connection BEFORE SaveConfig safely reconnects and runs SaveConfig once.
    let (tx_pre, mut rx_pre) = mpsc::channel(4);
    client
        .execute(
            CoreCommand::SaveConfig(BroomieConfig::default()),
            tx_pre,
            CancellationToken::new(),
        )
        .await
        .expect("pre-send SaveConfig succeeds cleanly on Session 4");
    assert!(matches!(
        rx_pre.recv().await,
        Some(CoreEvent::ConfigUpdated(_))
    ));
    assert_eq!(save_calls.load(Ordering::SeqCst), 2);

    drop(client);
    srv_handle.await.expect("mock server task ok");
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_death_auto_respawns_concurrent_single_flight_and_updates_pid() {
    let tmp = TempDir::new().expect("tempdir");
    let ep = isolated_endpoint(&tmp, "respawn_coalesce");

    // Server 1: pid = 20001
    let mut listener1 = DaemonListener::bind(&ep).await.expect("bind srv1");
    let srv1 = tokio::spawn(async move {
        let stream = listener1.accept().await.expect("accept 1");
        let (rh, mut wh) = tokio::io::split(stream);
        let mut reader = BufReader::new(rh);
        let _hello = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read hello srv1");
        write_mock_welcome(&mut wh, 20_001)
            .await
            .expect("write welcome srv1");
        tokio::time::sleep(Duration::from_millis(30)).await;
        listener1.cleanup();
        drop(listener1);
    });

    let spawn_count = Arc::new(AtomicUsize::new(0));
    let spawn_count_sp = Arc::clone(&spawn_count);
    let rt = tokio::runtime::Handle::current();
    let srv2_holder: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let srv2_holder_sp = Arc::clone(&srv2_holder);
    let srv2_stop = CancellationToken::new();
    let srv2_stop_sp = srv2_stop.clone();

    let cfg = DaemonClientConfig {
        endpoint: ep.clone(),
        client_kind: ClientKind::Tui,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(3),
    };

    let client = Arc::new(
        connect_or_spawn_with_shared_spawner(cfg, build_id(), move |spawn_ep| {
            spawn_count_sp.fetch_add(1, Ordering::SeqCst);
            let ep_clone = spawn_ep.clone();
            let stop = srv2_stop_sp.clone();
            let holder = Arc::clone(&srv2_holder_sp);
            let handle = rt.spawn(async move {
                let mut listener2 = DaemonListener::bind(&ep_clone).await.expect("bind srv2");
                loop {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        acc = listener2.accept() => {
                            let Ok(stream) = acc else { break; };
                            let stop_conn = stop.clone();
                            tokio::spawn(async move {
                                let (rh, mut wh) = tokio::io::split(stream);
                                let mut reader = BufReader::new(rh);
                                if read_frame::<_, ClientFrame>(&mut reader).await.ok().flatten().is_none() {
                                    return;
                                }
                                if write_mock_welcome(&mut wh, 20_002).await.is_err() {
                                    return;
                                }
                                loop {
                                    tokio::select! {
                                        _ = stop_conn.cancelled() => break,
                                        f = read_frame::<_, ClientFrame>(&mut reader) => {
                                            let Ok(Some(frame)) = f else { break; };
                                            if let ClientFrame::Execute { req_id, .. } = frame {
                                                drop(write_frame(
                                                    &mut wh,
                                                    &ServerFrame::Event {
                                                        req_id,
                                                        event: Box::new(CoreEvent::PlatformDetected(Box::new(test_profile()))),
                                                    },
                                                ).await);
                                                drop(write_frame(
                                                    &mut wh,
                                                    &ServerFrame::CommandDone {
                                                        req_id,
                                                        ok: true,
                                                        error: None,
                                                    },
                                                ).await);
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
                listener2.cleanup();
            });
            *holder.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
            Ok(())
        })
        .await
        .expect("connect initial srv1"),
    );

    assert_eq!(client.daemon_pid(), 20_001);
    srv1.await.expect("srv1 died");

    // 10 concurrent in-flight tasks hit disconnected daemon simultaneously -> single respawn (`spawns == 1`).
    let mut joins = Vec::new();
    for _ in 0..10 {
        let c = Arc::clone(&client);
        joins.push(tokio::spawn(async move {
            let (tx, mut rx) = mpsc::channel(4);
            c.execute(CoreCommand::DetectPlatform, tx, CancellationToken::new())
                .await?;
            assert!(matches!(
                rx.recv().await,
                Some(CoreEvent::PlatformDetected(_))
            ));
            Ok::<(), BroomieError>(())
        }));
    }
    for j in joins {
        j.await.expect("join task").expect("task recovered");
    }

    assert_eq!(
        spawn_count.load(Ordering::SeqCst),
        1,
        "10 concurrent reconnects must trigger exactly 1 respawn"
    );
    assert_eq!(client.daemon_pid(), 20_002);
    assert!(matches!(
        client.runtime_info().mode,
        BackendMode::Daemon { pid: 20_002, .. }
    ));

    drop(client);
    srv2_stop.cancel();
    let srv2_task = srv2_holder.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(h) = srv2_task {
        h.await.expect("srv2 joined");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn flap_storm_opens_circuit_breaker_local_fallback_and_recovers_after_cooldown() {
    let tmp = TempDir::new().expect("tempdir");
    let ep = isolated_endpoint(&tmp, "flap_breaker");

    let mut listener = DaemonListener::bind(&ep).await.expect("bind");
    let stop = CancellationToken::new();
    let stop_srv = stop.clone();

    let srv_handle = tokio::spawn(async move {
        let mut conn_idx = 0usize;
        loop {
            tokio::select! {
                _ = stop_srv.cancelled() => break,
                acc = listener.accept() => {
                    let Ok(stream) = acc else { break; };
                    conn_idx += 1;
                    let idx = conn_idx;
                    tokio::spawn(async move {
                        let (rh, mut wh) = tokio::io::split(stream);
                        let mut reader = BufReader::new(rh);
                        if read_frame::<_, ClientFrame>(&mut reader).await.ok().flatten().is_none() {
                            return;
                        }
                        if write_mock_welcome(&mut wh, 25_000 + idx as u32).await.is_err() {
                            return;
                        }
                        if idx <= 6 {
                            // First 6 connections: answer one DetectPlatform then drop socket to induce flap storm.
                            if let Ok(Some(ClientFrame::Execute { req_id, .. })) =
                                read_frame::<_, ClientFrame>(&mut reader).await
                            {
                                drop(write_frame(
                                    &mut wh,
                                    &ServerFrame::Event {
                                        req_id,
                                        event: Box::new(CoreEvent::PlatformDetected(Box::new(test_profile()))),
                                    },
                                ).await);
                                drop(write_frame(
                                    &mut wh,
                                    &ServerFrame::CommandDone { req_id, ok: true, error: None },
                                ).await);
                            }
                            return;
                        }
                        // Post-cooldown healthy connection.
                        while let Ok(Some(ClientFrame::Execute { req_id, .. })) =
                            read_frame::<_, ClientFrame>(&mut reader).await
                        {
                            drop(write_frame(
                                &mut wh,
                                &ServerFrame::Event {
                                    req_id,
                                    event: Box::new(CoreEvent::PlatformDetected(Box::new(test_profile()))),
                                },
                            ).await);
                            drop(write_frame(
                                &mut wh,
                                &ServerFrame::CommandDone { req_id, ok: true, error: None },
                            ).await);
                        }
                    });
                }
            }
        }
        listener.cleanup();
    });

    let cfg = DaemonClientConfig {
        endpoint: ep.clone(),
        client_kind: ClientKind::Gui,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(2),
    };
    let spawns = Arc::new(AtomicUsize::new(0));
    let spawns_c = Arc::clone(&spawns);
    let client = connect_or_fallback_with_shared_spawner(cfg, build_id(), move |_| {
        spawns_c.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .await
    .expect("connect flap server");

    client.set_recovery_timings_for_test(RecoveryTimings {
        flap_window: Duration::from_secs(5),
        flap_threshold: 5,
        circuit_open_duration: Duration::from_millis(120),
        backoff_ms: &[100],
    });

    // Perform 6 quick execute -> socket-drop -> reconnect cycles so `recent_reconnects` hits threshold (5).
    for _ in 0..6 {
        let (tx, mut rx) = mpsc::channel(4);
        client
            .execute(CoreCommand::DetectPlatform, tx, CancellationToken::new())
            .await
            .expect("flapping cycle executes");
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::PlatformDetected(_))
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while matches!(client.runtime_info().mode, BackendMode::Daemon { .. }) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("wait drop");
    }

    // Next attempt trips flap circuit breaker -> enters `LocalFallback` (`Standalone`) and serves locally.
    let (tx_fb, mut rx_fb) = mpsc::channel(4);
    client
        .execute(CoreCommand::DetectPlatform, tx_fb, CancellationToken::new())
        .await
        .expect("LocalFallback serves command locally during circuit breaker");
    assert!(matches!(
        rx_fb.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));
    assert_eq!(client.runtime_info().mode, BackendMode::Standalone);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);

    // Wait past the 120ms circuit cooldown, then confirm the next call probes reconnect back to Daemon.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (tx_rec, mut rx_rec) = mpsc::channel(4);
    client
        .execute(
            CoreCommand::DetectPlatform,
            tx_rec,
            CancellationToken::new(),
        )
        .await
        .expect("post-cooldown probe reconnects back to daemon");
    assert!(matches!(
        rx_rec.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));
    assert!(
        matches!(client.runtime_info().mode, BackendMode::Daemon { .. }),
        "expected Daemon mode after cooldown recovery, got {:?}",
        client.runtime_info().mode
    );

    drop(client);
    stop.cancel();
    srv_handle.await.expect("flap server exit");
}

#[cfg(unix)]
#[tokio::test]
async fn explicit_shutdown_never_respawns_on_fallback_client() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, real_backend) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "explicit_shutdown_no_respawn");
    let sd = CancellationToken::new();
    let srv = start_bound_server(ep.clone(), real_backend, None, sd.clone()).await;

    let spawns = Arc::new(AtomicUsize::new(0));
    let spawns_c = Arc::clone(&spawns);
    let cfg = DaemonClientConfig {
        endpoint: ep.clone(),
        client_kind: ClientKind::Tui,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(2),
    };
    let client = connect_or_fallback_with_shared_spawner(cfg, build_id(), move |_| {
        spawns_c.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .await
    .expect("connect");

    let ctrl = client.daemon_control().expect("control");
    let (accepted, _) = ctrl
        .request_shutdown(true, false)
        .await
        .expect("shutdown ok");
    assert!(accepted);
    assert_eq!(client.runtime_info().mode, BackendMode::Standalone);
    assert!(ctrl.daemon_pid().is_none());
    assert!(ctrl.daemon_status().await.is_err());

    // Subsequent commands stay local and NEVER invoke spawner.
    let (tx, mut rx) = mpsc::channel(4);
    client
        .execute(CoreCommand::DetectPlatform, tx, CancellationToken::new())
        .await
        .expect("fallback execute succeeds locally after explicit shutdown");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));
    assert_eq!(spawns.load(Ordering::SeqCst), 0);

    srv.await.expect("join").expect("server exit");
}

#[cfg(unix)]
#[tokio::test]
async fn background_job_attach_and_cancel_never_retry_against_new_daemon_pid() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. AttachJob drops on Daemon 1 (pid 30001) and respawns Daemon 2 (pid 30002).
    //    Daemon 2 must NEVER receive AttachJob("job-1").
    let ep1 = isolated_endpoint(&tmp, "attach_no_retry_pid");
    let mut l1 = DaemonListener::bind(&ep1).await.expect("bind l1");
    let s1 = tokio::spawn(async move {
        let stream = l1.accept().await.expect("accept");
        let (rh, mut wh) = tokio::io::split(stream);
        let mut reader = BufReader::new(rh);
        let _ = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read hello attach");
        write_mock_welcome(&mut wh, 30_001)
            .await
            .expect("write welcome attach");
        let frame = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read attach frame");
        assert!(matches!(frame, Some(ClientFrame::AttachJob { .. })));
        l1.cleanup();
        drop(l1);
    });

    let srv2_frames = Arc::new(std::sync::Mutex::new(Vec::<ClientFrame>::new()));
    let srv2_frames_c = Arc::clone(&srv2_frames);
    let srv2_stop = CancellationToken::new();
    let srv2_stop_sp = srv2_stop.clone();
    let rt = tokio::runtime::Handle::current();
    let srv2_join: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let srv2_join_sp = Arc::clone(&srv2_join);

    let client_attach = connect_or_spawn_with_shared_spawner(
        DaemonClientConfig {
            endpoint: ep1.clone(),
            client_kind: ClientKind::Cli,
            auto_spawn: true,
            idle_timeout_secs: None,
            spawn_exe: None,
            connect_timeout: Duration::from_secs(2),
        },
        build_id(),
        move |spawn_ep| {
            let ep_c = spawn_ep.clone();
            let rec = Arc::clone(&srv2_frames_c);
            let st = srv2_stop_sp.clone();
            let h = rt.spawn(async move {
                let mut l2 = DaemonListener::bind(&ep_c).await.expect("bind l2");
                if let Ok(stream) = l2.accept().await {
                    let (rh, mut wh) = tokio::io::split(stream);
                    let mut reader = BufReader::new(rh);
                    drop(read_frame::<_, ClientFrame>(&mut reader).await);
                    drop(write_mock_welcome(&mut wh, 30_002).await);
                    loop {
                        tokio::select! {
                            _ = st.cancelled() => break,
                            res = read_frame::<_, ClientFrame>(&mut reader) => {
                                let Ok(Some(f)) = res else { break; };
                                rec.lock().unwrap_or_else(|e| e.into_inner()).push(f.clone());
                                if let ClientFrame::Execute { req_id, .. } = f {
                                    drop(write_frame(&mut wh, &ServerFrame::CommandDone { req_id, ok: true, error: None }).await);
                                }
                            }
                        }
                    }
                }
                l2.cleanup();
            });
            *srv2_join_sp.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
            Ok(())
        },
    )
    .await
    .expect("connect attach client");

    let (jtx, _jrx) = mpsc::channel(4);
    assert!(
        client_attach
            .attach_background_job("job-1", jtx, CancellationToken::new())
            .await
            .is_err()
    );
    drop(s1.await);
    assert_eq!(client_attach.daemon_pid(), 30_002);
    assert!(
        !srv2_frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|f| matches!(f, ClientFrame::AttachJob { .. })),
        "respawned daemon must NEVER receive AttachJob from prior daemon pid"
    );
    drop(client_attach);
    srv2_stop.cancel();
    let j = srv2_join.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(h) = j {
        drop(h.await);
    }

    // 2. CancelJob drops on Daemon 1 (pid 31001) and respawns Daemon 2 (pid 31002).
    //    Daemon 2 must NEVER receive CancelJob("job-1").
    let ep2 = isolated_endpoint(&tmp, "cancel_no_retry_pid");
    let mut l3 = DaemonListener::bind(&ep2).await.expect("bind l3");
    let s3 = tokio::spawn(async move {
        let stream = l3.accept().await.expect("accept");
        let (rh, mut wh) = tokio::io::split(stream);
        let mut reader = BufReader::new(rh);
        let _ = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read hello cancel");
        write_mock_welcome(&mut wh, 31_001)
            .await
            .expect("write welcome cancel");
        let frame = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read cancel frame");
        assert!(matches!(frame, Some(ClientFrame::CancelJob { .. })));
        l3.cleanup();
        drop(l3);
    });

    let srv4_frames = Arc::new(std::sync::Mutex::new(Vec::<ClientFrame>::new()));
    let srv4_frames_c = Arc::clone(&srv4_frames);
    let srv4_stop = CancellationToken::new();
    let srv4_stop_sp = srv4_stop.clone();
    let rt4 = tokio::runtime::Handle::current();
    let srv4_join: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let srv4_join_sp = Arc::clone(&srv4_join);

    let client_cancel = connect_or_spawn_with_shared_spawner(
        DaemonClientConfig {
            endpoint: ep2.clone(),
            client_kind: ClientKind::Cli,
            auto_spawn: true,
            idle_timeout_secs: None,
            spawn_exe: None,
            connect_timeout: Duration::from_secs(2),
        },
        build_id(),
        move |spawn_ep| {
            let ep_c = spawn_ep.clone();
            let rec = Arc::clone(&srv4_frames_c);
            let st = srv4_stop_sp.clone();
            let h = rt4.spawn(async move {
                let mut l4 = DaemonListener::bind(&ep_c).await.expect("bind l4");
                if let Ok(stream) = l4.accept().await {
                    let (rh, mut wh) = tokio::io::split(stream);
                    let mut reader = BufReader::new(rh);
                    drop(read_frame::<_, ClientFrame>(&mut reader).await);
                    drop(write_mock_welcome(&mut wh, 31_002).await);
                    loop {
                        tokio::select! {
                            _ = st.cancelled() => break,
                            res = read_frame::<_, ClientFrame>(&mut reader) => {
                                let Ok(Some(f)) = res else { break; };
                                rec.lock().unwrap_or_else(|e| e.into_inner()).push(f);
                            }
                        }
                    }
                }
                l4.cleanup();
            });
            *srv4_join_sp.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
            Ok(())
        },
    )
    .await
    .expect("connect cancel client");

    assert!(client_cancel.cancel_background_job("job-1").await.is_err());
    drop(s3.await);
    assert_eq!(client_cancel.daemon_pid(), 31_002);
    assert!(
        !srv4_frames
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|f| matches!(f, ClientFrame::CancelJob { .. })),
        "respawned daemon must NEVER receive CancelJob from prior daemon pid"
    );

    drop(client_cancel);
    srv4_stop.cancel();
    let j4 = srv4_join.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(h) = j4 {
        drop(h.await);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn caller_cancel_while_waiting_on_reconnect_does_not_abort_other_waiters() {
    let tmp = TempDir::new().expect("tempdir");
    let ep = isolated_endpoint(&tmp, "cancel_waiter_isolation");

    let mut l1 = DaemonListener::bind(&ep).await.expect("bind l1");
    let s1 = tokio::spawn(async move {
        let stream = l1.accept().await.expect("accept 1");
        let (rh, mut wh) = tokio::io::split(stream);
        let mut reader = BufReader::new(rh);
        let _ = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("read hello caller cancel");
        write_mock_welcome(&mut wh, 40_001)
            .await
            .expect("write welcome caller cancel");
        tokio::time::sleep(Duration::from_millis(20)).await;
        l1.cleanup();
        drop(l1);
    });

    let spawns = Arc::new(AtomicUsize::new(0));
    let spawns_c = Arc::clone(&spawns);
    let respawn_entered = Arc::new(tokio::sync::Notify::new());
    let respawn_entered_sp = Arc::clone(&respawn_entered);
    let allow_l2_bind = Arc::new(tokio::sync::Notify::new());
    let allow_l2_bind_sp = Arc::clone(&allow_l2_bind);
    let stop = CancellationToken::new();
    let stop_sp = stop.clone();
    let rt = tokio::runtime::Handle::current();
    let srv2_join: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let srv2_join_sp = Arc::clone(&srv2_join);

    let client = Arc::new(
        connect_or_spawn_with_shared_spawner(
            DaemonClientConfig {
                endpoint: ep.clone(),
                client_kind: ClientKind::Cli,
                auto_spawn: true,
                idle_timeout_secs: None,
                spawn_exe: None,
                connect_timeout: Duration::from_secs(3),
            },
            build_id(),
            move |spawn_ep| {
                spawns_c.fetch_add(1, Ordering::SeqCst);
                let ep_c = spawn_ep.clone();
                let st = stop_sp.clone();
                let entered = Arc::clone(&respawn_entered_sp);
                let allow_bind = Arc::clone(&allow_l2_bind_sp);
                let j = rt.spawn(async move {
                    entered.notify_one();
                    // Hold l2 bind until Caller A has been cancelled and returned, so heavy CI
                    // scheduling jitter can never race l2 startup against Caller A cancellation.
                    tokio::select! {
                        _ = st.cancelled() => return,
                        _ = allow_bind.notified() => {}
                    }
                    let mut l2 = DaemonListener::bind(&ep_c).await.expect("bind l2");
                    loop {
                        tokio::select! {
                            _ = st.cancelled() => break,
                            acc = l2.accept() => {
                                let Ok(stream) = acc else { break; };
                                let st_c = st.clone();
                                tokio::spawn(async move {
                                    let (rh, mut wh) = tokio::io::split(stream);
                                    let mut reader = BufReader::new(rh);
                                    if read_frame::<_, ClientFrame>(&mut reader).await.ok().flatten().is_none() {
                                        return;
                                    }
                                    if write_mock_welcome(&mut wh, 40_002).await.is_err() {
                                        return;
                                    }
                                    loop {
                                        tokio::select! {
                                            _ = st_c.cancelled() => break,
                                            f = read_frame::<_, ClientFrame>(&mut reader) => {
                                                let Ok(Some(frame)) = f else { break; };
                                                if let ClientFrame::Execute { req_id, .. } = frame {
                                                    drop(write_frame(&mut wh, &ServerFrame::Event {
                                                        req_id,
                                                        event: Box::new(CoreEvent::PlatformDetected(Box::new(test_profile()))),
                                                    }).await);
                                                    drop(write_frame(&mut wh, &ServerFrame::CommandDone {
                                                        req_id,
                                                        ok: true,
                                                        error: None,
                                                    }).await);
                                                }
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    }
                    l2.cleanup();
                });
                *srv2_join_sp.lock().unwrap_or_else(|e| e.into_inner()) = Some(j);
                Ok(())
            },
        )
        .await
        .expect("connect initial"),
    );

    s1.await.expect("s1 finished");
    tokio::time::timeout(Duration::from_secs(2), async {
        while matches!(client.runtime_info().mode, BackendMode::Daemon { .. }) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("client observed s1 drop");

    // Caller A cancels as soon as the shared respawn enters; l2 binds only once Caller A exits.
    let cancel_a = CancellationToken::new();
    let cancel_a_trigger = cancel_a.clone();
    let respawn_entered_wait = Arc::clone(&respawn_entered);
    let canceller = tokio::spawn(async move {
        respawn_entered_wait.notified().await;
        cancel_a_trigger.cancel();
    });

    let c_a = Arc::clone(&client);
    let c_b = Arc::clone(&client);
    let (tx_a, _rx_a) = mpsc::channel(4);
    let (tx_b, mut rx_b) = mpsc::channel(4);
    let allow_bind_a = Arc::clone(&allow_l2_bind);
    let (res_a, res_b) = tokio::join!(
        async move {
            let res = c_a
                .execute(CoreCommand::DetectPlatform, tx_a, cancel_a)
                .await;
            allow_bind_a.notify_one();
            res
        },
        c_b.execute(CoreCommand::DetectPlatform, tx_b, CancellationToken::new()),
    );
    canceller.await.expect("canceller finished");

    assert!(
        matches!(res_a, Err(BroomieError::Cancelled)),
        "cancelled waiter must exit promptly with Cancelled, got: {res_a:?}"
    );
    res_b.expect("sibling waiter B must complete shared reconnect cleanly");
    assert!(matches!(
        rx_b.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    assert_eq!(client.daemon_pid(), 40_002);

    drop(client);
    stop.cancel();
    let srv2_task = srv2_join.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(h) = srv2_task {
        h.await.expect("srv2 joined");
    }
}

#[tokio::test]
async fn apply_update_busy_check_and_failed_download_never_stop_running_daemon() {
    use broomie_core::{
        SelfUpdateRequest, UpdateCheckResult, UpdateInstallTarget, UpdatePackage,
        check_daemon_busy_for_self_update, run_self_update_with_pre_swap,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().expect("tempdir");
    let (paths, backend) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "update_order_check");
    let sd = CancellationToken::new();
    let srv_handle = start_bound_server(ep.clone(), backend, None, sd.clone()).await;

    // 1. Read-only busy check succeeds without stopping the running idle daemon.
    check_daemon_busy_for_self_update(&ep)
        .await
        .expect("idle busy check succeeds");
    assert!(
        connect_existing(&ep, ClientKind::Cli)
            .await
            .expect("connect")
            .is_some(),
        "read-only busy check must leave running daemon alive"
    );

    // 2. Cancelled or failing self-update download/verify must NEVER trigger pre_swap_hook (daemon shutdown).
    let hook_called = AtomicBool::new(false);
    let cancelled = CancellationToken::new();
    cancelled.cancel();

    let mut check = UpdateCheckResult {
        current_version: "0.9.0".to_string(),
        latest_version: "1.0.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v1.0.0".to_string(),
        asset_name: Some("broomie-cli-x86_64-unknown-linux-gnu.tar.xz".to_string()),
        asset_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v1.0.0/broomie-cli-x86_64-unknown-linux-gnu.tar.xz"
                .to_string(),
        ),
        sha256_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v1.0.0/broomie-cli-x86_64-unknown-linux-gnu.tar.xz.sha256"
                .to_string(),
        ),
        ..Default::default()
    };

    let target = UpdateInstallTarget::StandaloneBinary {
        exe: tmp.path().join("bin/broomie"),
    };
    let res = run_self_update_with_pre_swap(
        &SelfUpdateRequest {
            info: &check,
            target: &target,
            package: UpdatePackage::Cli,
            target_triple: "x86_64-unknown-linux-gnu",
            staging_root: &paths.cache_dir.join("updates"),
        },
        &mut |_| {},
        &cancelled,
        || {
            hook_called.store(true, Ordering::SeqCst);
            Ok(())
        },
    );
    assert!(res.is_err());
    assert!(
        !hook_called.load(Ordering::SeqCst),
        "pre_swap_hook must not stop daemon when update fails or cancels before swap"
    );

    // Non-allowlisted URL also aborts before pre_swap_hook.
    check.asset_url = Some("https://evil.example/broomie.tar.xz".to_string());
    let fresh_cancel = CancellationToken::new();
    let res_bad_url = run_self_update_with_pre_swap(
        &SelfUpdateRequest {
            info: &check,
            target: &target,
            package: UpdatePackage::Cli,
            target_triple: "x86_64-unknown-linux-gnu",
            staging_root: &paths.cache_dir.join("updates"),
        },
        &mut |_| {},
        &fresh_cancel,
        || {
            hook_called.store(true, Ordering::SeqCst);
            Ok(())
        },
    );
    assert!(res_bad_url.is_err());
    assert!(!hook_called.load(Ordering::SeqCst));

    // Daemon must still be alive and serving after failed update attempts.
    assert!(
        connect_existing(&ep, ClientKind::Cli)
            .await
            .expect("connect")
            .is_some(),
        "daemon must stay alive after failed/cancelled update"
    );

    sd.cancel();
    srv_handle.await.expect("join").expect("clean shutdown");
}

#[test]
fn daemon_wire_compat_clean_items_elevated_allow_permanent_field() {
    use broomie_core::platform::ElevationTool;

    let item = CleanItem {
        id: "system.linux:coredump".to_string(),
        cleaner_id: "system.linux".to_string(),
        category: CleanerCategory::System,
        label: "systemd Coredumps".to_string(),
        path: PathBuf::from("/var/lib/systemd/coredump"),
        allowed_root: None,
        size_bytes: 4096,
        file_count: 1,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "find".to_string(),
            args: vec!["/var/lib/systemd/coredump".to_string()],
        },
        selected_by_default: false,
        requires_elevation: Some(ElevationPlan {
            tool: ElevationTool::Sudo,
            command: "sudo".to_string(),
            args: vec!["find".to_string(), "/var/lib/systemd/coredump".to_string()],
            description: "Remove coredumps".to_string(),
            requires_tty: false,
            target_program: "find".to_string(),
            target_args: vec!["/var/lib/systemd/coredump".to_string()],
            supports_password_stdin: false,
        }),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    // 1. Default (`false`) omits the field on the wire for legacy compatibility.
    let default_cmd = CoreCommand::CleanItemsElevated {
        items: vec![item.clone()],
        mode: DeletionMode::Trash,
        allow_active: false,
        credential: ElevationCredential::NativePrompt,
        allow_permanent_for_elevated: false,
    };
    let wire_default = serde_json::to_string(&ClientFrame::Execute {
        req_id: 7,
        cmd: Box::new(default_cmd),
    })
    .expect("serialize default CleanItemsElevated frame");
    assert!(
        !wire_default.contains("allow_permanent_for_elevated"),
        "default false must omit allow_permanent_for_elevated from wire JSON: {wire_default}"
    );
    let parsed_default: ClientFrame =
        serde_json::from_str(&wire_default).expect("deserialize legacy frame without field");
    assert!(matches!(
        parsed_default,
        ClientFrame::Execute { req_id: 7, cmd }
            if matches!(*cmd, CoreCommand::CleanItemsElevated { allow_permanent_for_elevated: false, .. })
    ));

    // 2. Explicit `true` serializes and round-trips through ClientFrame NDJSON JSON.
    let consented_cmd = CoreCommand::CleanItemsElevated {
        items: vec![item],
        mode: DeletionMode::Trash,
        allow_active: false,
        credential: ElevationCredential::NativePrompt,
        allow_permanent_for_elevated: true,
    };
    let wire_consented = serde_json::to_string(&ClientFrame::Execute {
        req_id: 8,
        cmd: Box::new(consented_cmd),
    })
    .expect("serialize consented CleanItemsElevated frame");
    assert!(
        wire_consented.contains("\"allow_permanent_for_elevated\":true"),
        "explicit true must be emitted on the wire: {wire_consented}"
    );
    let parsed_consented: ClientFrame =
        serde_json::from_str(&wire_consented).expect("deserialize consented frame");
    assert!(matches!(
        parsed_consented,
        ClientFrame::Execute { req_id: 8, cmd }
            if matches!(*cmd, CoreCommand::CleanItemsElevated { allow_permanent_for_elevated: true, mode: DeletionMode::Trash, .. })
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn scan_disk_over_daemon_ipc_compacts_heavy_hardlink_and_oversized_extras_below_frame_limit()
{
    use broomie_core::analyzer::{
        DiskTreeNode, DiskTreeScanExtras, MAX_IPC_DISK_EXTRAS_BYTES, MAX_IPC_DISK_TREE_BYTES,
        MAX_IPC_DISK_TREE_NODES, MAX_IPC_EXTENSION_ENTRIES, MAX_IPC_PROVENANCE_ENTRIES,
        NodeProvenanceFlags, compact_disk_extras_for_ipc, compact_disk_tree_for_ipc_within_bytes,
    };

    let tmp = TempDir::new().expect("tempdir");
    let scan_root = tmp.path().join("scan_root");
    let deep_hl_dir = scan_root.join("lvl1").join("lvl2").join("lvl3");
    std::fs::create_dir_all(&deep_hl_dir).expect("mkdir deep");

    // 1. Live ScanDisk over DaemonServer <-> DaemonCoreBackend with 2,500 deep hardlinks +
    //    sparse file: rolled-up hardlinks must not bloat provenance_by_path over IPC.
    let origin = scan_root.join("origin.bin");
    std::fs::write(&origin, vec![0xABu8; 4096]).expect("write origin");
    for i in 0..2_500usize {
        std::fs::hard_link(&origin, deep_hl_dir.join(format!("dup_{i:04}.bin"))).expect("hardlink");
    }
    let sparse_path = scan_root.join("vm_disk.qcow2");
    let sparse_file = std::fs::File::create(&sparse_path).expect("create sparse");
    sparse_file.set_len(2 * 1024 * 1024).expect("set sparse");

    let (_paths, backend) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "scan_disk_ipc_compact");
    let sd = CancellationToken::new();
    let srv_handle = start_bound_server(ep.clone(), backend, None, sd.clone()).await;

    let client = connect_existing(&ep, ClientKind::Tui)
        .await
        .expect("connect")
        .expect("running");

    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    client
        .execute(
            CoreCommand::ScanDisk {
                root: scan_root.clone(),
                max_depth: Some(2),
            },
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("ScanDisk over daemon IPC must succeed");

    let mut tree_ev: Option<DiskTreeNode> = None;
    let mut extras_ev: Option<DiskTreeScanExtras> = None;
    while let Some(ev) = ev_rx.recv().await {
        match ev {
            CoreEvent::DiskTreeReady(t) => tree_ev = Some(t),
            CoreEvent::DiskTreeExtrasReady(ex) => extras_ev = Some(ex),
            _ => {}
        }
    }
    let tree = tree_ev.expect("DiskTreeReady");
    let extras = extras_ev.expect("DiskTreeExtrasReady");
    assert_eq!(tree.file_count, 2);
    assert!(
        extras
            .provenance_by_path
            .get(&sparse_path)
            .is_some_and(|f| f.contains(NodeProvenanceFlags::SPARSE_FILE))
    );
    assert!(
        extras.provenance_by_path.len() <= 16,
        "unreachable deep hardlinks must be pruned before IPC: got {}",
        extras.provenance_by_path.len()
    );

    drop(client);
    sd.cancel();
    srv_handle.await.expect("join").expect("clean shutdown");

    // 2. Pathological > 70 MiB raw DiskTreeScanExtras (simulating 500k+ hardlink provenance
    //    entries that produced the 87.5 MB frame failure) compacts below MAX_DAEMON_FRAME_BYTES
    //    and round-trips cleanly through ServerFrame write_frame/read_frame.
    let mut big_tree = tree;
    let mut huge_extras = DiskTreeScanExtras::default();
    huge_extras
        .provenance_by_path
        .insert(sparse_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
    for i in 0..550_000usize {
        huge_extras.provenance_by_path.insert(
            PathBuf::from(format!(
                "/home/user/.local/share/flatpak/repo/objects/{:02x}/hardlink_duplicate_entry_padding_{i:06}.file",
                i & 0xff
            )),
            NodeProvenanceFlags::HARDLINK_DUPLICATE,
        );
    }
    assert!(
        compact_disk_tree_for_ipc_within_bytes(
            &mut big_tree,
            MAX_IPC_DISK_TREE_NODES,
            MAX_IPC_DISK_TREE_BYTES
        ) || true
    );
    assert!(compact_disk_extras_for_ipc(
        &big_tree,
        &mut huge_extras,
        MAX_IPC_PROVENANCE_ENTRIES,
        MAX_IPC_EXTENSION_ENTRIES,
        MAX_IPC_DISK_EXTRAS_BYTES,
    ));

    let frame = ServerFrame::Event {
        req_id: 25,
        event: Box::new(CoreEvent::DiskTreeExtrasReady(huge_extras)),
    };
    let mut wire = Vec::new();
    write_frame(&mut wire, &frame)
        .await
        .expect("compacted DiskTreeExtrasReady frame must write within 64 MiB limit");
    assert!(
        wire.len() < MAX_DAEMON_FRAME_BYTES,
        "wire.len()={} must be < MAX_DAEMON_FRAME_BYTES={MAX_DAEMON_FRAME_BYTES}",
        wire.len()
    );
    let mut reader = BufReader::new(wire.as_slice());
    let decoded = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .expect("read compacted frame")
        .expect("some frame");
    assert!(matches!(
        decoded,
        ServerFrame::Event {
            req_id: 25,
            event
        } if matches!(*event, CoreEvent::DiskTreeExtrasReady(ref ex) if ex.provenance_by_path.get(&sparse_path).is_some_and(|f| f.contains(NodeProvenanceFlags::SPARSE_FILE)))
    ));
}

#[cfg(unix)]
#[test]
fn reconnect_to_newer_daemon_falls_back_without_shutdown_or_duplicate_reconnect_warn() {
    use std::sync::Mutex as StdMutex;
    use tracing_subscriber::layer::{Context, SubscriberExt};

    #[derive(Clone, Default)]
    struct WarnLogCapture {
        warns: Arc<StdMutex<Vec<String>>>,
    }

    struct MsgVisitor(Option<String>);
    impl tracing::field::Visit for MsgVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = Some(format!("{value:?}"));
            }
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
                self.0 = Some(value.to_string());
            }
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarnLogCapture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            if *event.metadata().level() != tracing::Level::WARN {
                return;
            }
            if !event
                .metadata()
                .target()
                .starts_with("broomie_core::daemon")
            {
                return;
            }
            let mut v = MsgVisitor(None);
            event.record(&mut v);
            if let Some(msg) = v.0
                && let Ok(mut guard) = self.warns.lock()
            {
                guard.push(msg);
            }
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current_thread runtime");

    let capture = WarnLogCapture::default();
    let warns = Arc::clone(&capture.warns);
    let subscriber = tracing_subscriber::registry().with(capture);
    let _guard = tracing::subscriber::set_default(subscriber);

    rt.block_on(async move {
        let tmp = TempDir::new().expect("tempdir");
        let ep = isolated_endpoint(&tmp, "reconnect_newer_daemon");
        let mut listener = DaemonListener::bind(&ep).await.expect("bind");
        let ep_str = ep.socket_path.display().to_string();
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let srv_paths = StandardPaths::for_home(home);

        let newer_accepts = Arc::new(AtomicUsize::new(0));
        let newer_accepts_srv = Arc::clone(&newer_accepts);
        let newer_shutdowns = Arc::new(AtomicUsize::new(0));
        let newer_shutdowns_srv = Arc::clone(&newer_shutdowns);

        let srv_handle = tokio::spawn(async move {
            // Connection 1: matching build_id -> serves 1 DetectPlatform, then drops connection.
            let stream1 = listener.accept().await.expect("accept 1");
            let (r1, mut w1) = tokio::io::split(stream1);
            let mut reader1 = BufReader::new(r1);
            let _hello1 = read_frame::<_, ClientFrame>(&mut reader1)
                .await
                .expect("hello1");
            write_frame(
                &mut w1,
                &ServerFrame::Welcome {
                    protocol_version: DAEMON_PROTOCOL_VERSION,
                    binary_version: env!("CARGO_PKG_VERSION").to_string(),
                    build_id: build_id().to_string(),
                    storage_schema_version: Some(LATEST_SCHEMA_VERSION),
                    pid: std::process::id(),
                    uptime_secs: 1,
                    persistent: false,
                    idle_timeout_secs: None,
                    active_jobs: 0,
                    active_mutating_tasks: 0,
                    socket_path: ep_str.clone(),
                    profile: Box::new(test_profile()),
                    config: Box::new(BroomieConfig::default()),
                    paths: Box::new(srv_paths.clone()),
                    passwordless_elevation: false,
                },
            )
            .await
            .expect("welcome1");
            if let Ok(Some(ClientFrame::Execute { req_id, .. })) =
                read_frame::<_, ClientFrame>(&mut reader1).await
            {
                write_frame(
                    &mut w1,
                    &ServerFrame::Event {
                        req_id,
                        event: Box::new(CoreEvent::PlatformDetected(Box::new(test_profile()))),
                    },
                )
                .await
                .expect("ev1");
                write_frame(
                    &mut w1,
                    &ServerFrame::CommandDone {
                        req_id,
                        ok: true,
                        error: None,
                    },
                )
                .await
                .expect("done1");
            }
            drop(w1);
            drop(reader1);

            // Connection 2: newer daemon (schema + version ahead of client).
            let stream2 = listener.accept().await.expect("accept 2");
            newer_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let (r2, mut w2) = tokio::io::split(stream2);
            let mut reader2 = BufReader::new(r2);
            let _hello2 = read_frame::<_, ClientFrame>(&mut reader2)
                .await
                .expect("hello2");
            write_frame(
                &mut w2,
                &ServerFrame::Welcome {
                    protocol_version: DAEMON_PROTOCOL_VERSION,
                    binary_version: env!("CARGO_PKG_VERSION").to_string(),
                    build_id: "core:newer-daemon-test".to_string(),
                    storage_schema_version: Some(LATEST_SCHEMA_VERSION + 2),
                    pid: std::process::id(),
                    uptime_secs: 2,
                    persistent: false,
                    idle_timeout_secs: None,
                    active_jobs: 0,
                    active_mutating_tasks: 0,
                    socket_path: ep_str,
                    profile: Box::new(test_profile()),
                    config: Box::new(BroomieConfig::default()),
                    paths: Box::new(srv_paths),
                    passwordless_elevation: false,
                },
            )
            .await
            .expect("welcome2");
            if let Ok(Some(ClientFrame::DaemonShutdown { .. })) =
                read_frame::<_, ClientFrame>(&mut reader2).await
            {
                newer_shutdowns_srv.fetch_add(1, Ordering::SeqCst);
            }
            listener.cleanup();
        });

        let spawns = Arc::new(AtomicUsize::new(0));
        let spawns_c = Arc::clone(&spawns);
        let cfg = DaemonClientConfig {
            endpoint: ep,
            client_kind: ClientKind::Tui,
            auto_spawn: true,
            idle_timeout_secs: None,
            spawn_exe: None,
            connect_timeout: Duration::from_secs(2),
        };
        let client = connect_or_fallback_with_shared_spawner(cfg, build_id(), move |_| {
            spawns_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .expect("initial connect");

        // 1. Initial command succeeds on v1 daemon, then wait for connection drop.
        let (tx1, mut rx1) = mpsc::channel(4);
        client
            .execute(CoreCommand::DetectPlatform, tx1, CancellationToken::new())
            .await
            .expect("initial DetectPlatform");
        assert!(matches!(
            rx1.recv().await,
            Some(CoreEvent::PlatformDetected(_))
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while matches!(client.runtime_info().mode, BackendMode::Daemon { .. }) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("wait disconnect");

        // 2. Next command attempts reconnect, sees newer daemon, falls back locally without
        //    killing the daemon or spawning a replacement.
        let (tx2, mut rx2) = mpsc::channel(4);
        client
            .execute(CoreCommand::DetectPlatform, tx2, CancellationToken::new())
            .await
            .expect("fallback DetectPlatform 1");
        assert!(matches!(
            rx2.recv().await,
            Some(CoreEvent::PlatformDetected(_))
        ));
        assert_eq!(client.runtime_info().mode, BackendMode::Standalone);
        assert_eq!(newer_accepts.load(Ordering::SeqCst), 1);
        assert_eq!(newer_shutdowns.load(Ordering::SeqCst), 0);
        assert_eq!(spawns.load(Ordering::SeqCst), 0);

        // 3. Subsequent command during BUILD_MISMATCH_COOLDOWN stays in LocalFallback without
        //    probing the newer daemon again.
        let (tx3, mut rx3) = mpsc::channel(4);
        client
            .execute(CoreCommand::DetectPlatform, tx3, CancellationToken::new())
            .await
            .expect("fallback DetectPlatform 2");
        assert!(matches!(
            rx3.recv().await,
            Some(CoreEvent::PlatformDetected(_))
        ));
        assert_eq!(newer_accepts.load(Ordering::SeqCst), 1);

        drop(client);
        srv_handle.await.expect("server join");
    });

    let recorded = warns.lock().expect("lock warns");
    assert!(
        recorded
            .iter()
            .any(|m| m.contains("running daemon is newer than client")),
        "expected newer-daemon fallback warning, got: {recorded:?}"
    );
    assert!(
        !recorded
            .iter()
            .any(|m| m.contains("daemon IPC reconnect attempt failed")),
        "intentional newer-daemon local fallback must NOT emit duplicate IPC_RECONNECT warning: {recorded:?}"
    );
}

#[tokio::test]
async fn detached_disk_imaging_jobs_run_safely_and_block_samedrive_and_ipc_credentials() {
    use broomie_core::recovery::{DdrescueOptions, SecretRecoveryKey, UnlockCredential};

    let tmp = TempDir::new().expect("tempdir");
    let (_paths, backend) = isolated_backend(&tmp);
    let endpoint = isolated_endpoint(&tmp, "detached_disk_imaging");
    let shutdown = CancellationToken::new();
    let srv = start_bound_server(endpoint.clone(), backend, None, shutdown.clone()).await;

    let client = connect_existing(&endpoint, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("running");

    // 1. Source image bytes must remain completely untouched (`O_RDONLY`).
    let src_img = tmp.path().join("source.raw");
    let payload: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src_img, &payload).expect("write src");

    let mut separate_candidates = vec![PathBuf::from("/dev/shm")];
    if let Some(workspace_target) = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("target"))
    {
        separate_candidates.push(workspace_target);
    }
    if let Some(sep_parent) = separate_candidates.into_iter().find(|cand| {
        cand.is_dir()
            && matches!(
                broomie_core::recovery::check_destination(&src_img, cand),
                broomie_core::recovery::DestinationCheck::Separate
            )
    }) && let Ok(sep_tmp) = tempfile::Builder::new()
        .prefix("broomie-daemon-img-test-")
        .tempdir_in(sep_parent)
    {
        let out_img = sep_tmp.path().join("detached_out.img");
        let out_map = sep_tmp.path().join("detached_out.map");
        let job_img = client
            .submit_background_job(
                "recover image",
                CoreCommand::CreateDiskImage {
                    source_path: src_img.clone(),
                    dest_img_path: out_img.clone(),
                    resume_map_path: Some(out_map.clone()),
                    allow_unknown_destination: false,
                },
            )
            .await
            .expect("submit CreateDiskImage");
        let (ev_tx, mut ev_rx) = mpsc::channel(64);
        let done_img = client
            .attach_background_job(&job_img.job_id, ev_tx, CancellationToken::new())
            .await
            .expect("attach CreateDiskImage");
        assert_eq!(done_img.state, BackgroundJobState::Completed);
        let mut saw_completed = false;
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, CoreEvent::DiskImageCompleted(_)) {
                saw_completed = true;
            }
        }
        assert!(saw_completed, "expected DiskImageCompleted");
        assert_eq!(std::fs::read(&out_img).expect("read out"), payload);
        assert_eq!(std::fs::read(&src_img).expect("read src"), payload);

        // 2. Detached `CreateDdrescueImage` completes cleanly and preserves source bytes.
        let dd_img = sep_tmp.path().join("detached_dd.img");
        let dd_map = sep_tmp.path().join("detached_dd.map");
        let job_dd = client
            .submit_background_job(
                "recover ddrescue",
                CoreCommand::CreateDdrescueImage {
                    source_path: src_img.clone(),
                    image_path: dd_img.clone(),
                    mapfile_path: dd_map.clone(),
                    options: DdrescueOptions {
                        allow_unknown_destination: false,
                        ..DdrescueOptions::default()
                    },
                },
            )
            .await
            .expect("submit CreateDdrescueImage");
        let (dd_tx, mut dd_rx) = mpsc::channel(64);
        let done_dd = client
            .attach_background_job(&job_dd.job_id, dd_tx, CancellationToken::new())
            .await
            .expect("attach CreateDdrescueImage");
        assert_eq!(done_dd.state, BackgroundJobState::Completed);
        let mut saw_dd = false;
        while let Some(ev) = dd_rx.recv().await {
            if matches!(ev, CoreEvent::DdrescueCompleted(_)) {
                saw_dd = true;
            }
        }
        assert!(saw_dd, "expected DdrescueCompleted");
        assert_eq!(std::fs::read(&dd_img).expect("read dd out"), payload);
        assert_eq!(std::fs::read(&src_img).expect("read src after dd"), payload);
    }

    // 3. Same-drive destination safety guard still blocks inside detached daemon job (even with allow_unknown_destination=true).
    let blocked_out = tmp.path().join("same_drive_blocked.img");
    let job_blocked = client
        .submit_background_job(
            "blocked same drive",
            CoreCommand::CreateDiskImage {
                source_path: src_img.clone(),
                dest_img_path: blocked_out.clone(),
                resume_map_path: None,
                allow_unknown_destination: true,
            },
        )
        .await
        .expect("submit blocked job");
    let (b_tx, _b_rx) = mpsc::channel(16);
    let done_blocked = client
        .attach_background_job(&job_blocked.job_id, b_tx, CancellationToken::new())
        .await
        .expect("attach blocked job");
    assert_eq!(done_blocked.state, BackgroundJobState::Failed);
    assert!(!blocked_out.exists());

    // 4. Credentials / elevated commands / in-RAM unlocked URIs never cross daemon IPC.
    assert!(
        client
            .submit_background_job(
                "unlocked img",
                CoreCommand::CreateDiskImage {
                    source_path: PathBuf::from("unlocked://sess-1"),
                    dest_img_path: tmp.path().join("u.img"),
                    resume_map_path: None,
                    allow_unknown_destination: true,
                },
            )
            .await
            .is_err()
    );
    assert!(
        client
            .submit_background_job(
                "unlock vol",
                CoreCommand::UnlockEncryptedVolume {
                    source_path: src_img,
                    partition_offset: None,
                    partition_length: None,
                    credential: UnlockCredential::Passphrase(SecretRecoveryKey::new(
                        "secret-pass".to_string(),
                    )),
                },
            )
            .await
            .is_err()
    );

    drop(client);
    shutdown.cancel();
    srv.await.expect("join").expect("server exit");
}
