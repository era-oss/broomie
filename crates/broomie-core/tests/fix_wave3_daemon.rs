#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use broomie_core::daemon::client::{
    connect_or_fallback_with_shared_spawner, connect_or_spawn_with_shared_spawner,
    connect_or_spawn_with_spawner,
};
use broomie_core::daemon::protocol::{read_frame, write_frame};
use broomie_core::daemon::server::{
    is_background_job_allowed, is_elevated_ipc_rejected, is_mutating_command,
};
use broomie_core::daemon::transport::{DaemonListener, connect_stream};
use broomie_core::platform::{
    ElevationCredential, ElevationPlan, ElevationTool, LinuxDistro, MockElevationRunner, OsKind,
    PlatformProfile, PrivilegeLevel, StandardPaths,
};
use broomie_core::recovery::{
    ConflictPolicy, ScanMode, VirtualRaidConfig, VirtualRaidLayout, VirtualRaidLevel,
    VirtualRaidMemberSpec,
};
use broomie_core::storage::{LATEST_SCHEMA_VERSION, StorageDb};
use broomie_core::{
    BroomieConfig, BroomieError, ClientFrame, ClientKind, CoreBackend, CoreCommand, CoreEvent,
    CustomDiskActionHook, DAEMON_PROTOCOL_VERSION, DaemonClientConfig, DaemonEndpoint,
    DaemonServer, DaemonServerConfig, DeletionMode, OptimizationAction, OptimizationCategory,
    OptimizationRecommendation, OptimizationRisk, OptimizationSeverity, OptimizationSummary,
    RealCoreBackend, RecoverySessionSummary, ServerFrame, build_id, connect_existing,
    is_idempotent_retryable_command, prepare_daemon_for_self_update,
};
use tempfile::TempDir;
use tokio::io::BufReader;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn test_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "fix-wave3-daemon-test".to_string(),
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
            r"\\.\pipe\broomie-wave3-daemon-{}-{seq}-{name}",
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
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<Result<(), BroomieError>> {
    let cfg = DaemonServerConfig {
        endpoint,
        idle_timeout_secs: None,
        embed_sentinel: false,
        headless: false,
    };
    let server = DaemonServer::bind_with_options(cfg, backend, None, shutdown)
        .await
        .expect("bind daemon server");
    tokio::spawn(async move { server.serve().await })
}

async fn raw_handshake(
    endpoint: &DaemonEndpoint,
) -> (
    BufReader<tokio::io::ReadHalf<broomie_core::daemon::transport::DaemonStream>>,
    tokio::io::WriteHalf<broomie_core::daemon::transport::DaemonStream>,
) {
    let stream = connect_stream(endpoint).await.expect("connect raw");
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    write_frame(
        &mut w,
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
        .expect("read welcome")
        .expect("welcome frame");
    assert!(matches!(welcome, ServerFrame::Welcome { .. }));
    (reader, w)
}

fn sample_opt(action: OptimizationAction) -> OptimizationRecommendation {
    OptimizationRecommendation {
        id: "opt.arbitrary.caller".to_string(),
        title: "Caller supplied".to_string(),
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
        action,
        reversible: false,
    }
}

#[tokio::test]
async fn core05_core07_core11_ipc_rejects_dangerous_and_routes_elevated_locally() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, backend) = isolated_backend(&tmp);
    let endpoint = isolated_endpoint(&tmp, "ipc_reject");
    let shutdown = CancellationToken::new();
    let handle = start_bound_server(endpoint.clone(), backend, shutdown.clone()).await;

    // 1. Predicate checks.
    assert!(is_elevated_ipc_rejected(&CoreCommand::CompactWslVhdx {
        prune_docker: false,
        distros: Vec::new(),
    }));
    assert!(is_elevated_ipc_rejected(&CoreCommand::UninstallApp {
        app_identifier: "pkg".to_string(),
        remnants_only: false,
        mode: DeletionMode::DryRun,
        keep_data: false,
        selected_remnant_paths: None,
        credential: Default::default(),
        allow_permanent_for_elevated: false,
    }));
    assert!(!is_elevated_ipc_rejected(&CoreCommand::UninstallApp {
        app_identifier: "pkg".to_string(),
        remnants_only: true,
        mode: DeletionMode::DryRun,
        keep_data: false,
        selected_remnant_paths: None,
        credential: Default::default(),
        allow_permanent_for_elevated: false,
    }));

    let non_elev_cmd_opt = sample_opt(OptimizationAction::Command {
        program: "python3".to_string(),
        args: vec!["-c".to_string(), "print(1)".to_string()],
        requires_elevation: None,
    });
    assert!(is_elevated_ipc_rejected(&CoreCommand::ApplyOptimization {
        recommendation: Box::new(non_elev_cmd_opt.clone()),
        dry_run: true,
        credential: ElevationCredential::NativePrompt,
    }));

    let elev_cmd_opt = sample_opt(OptimizationAction::Command {
        program: "fstrim".to_string(),
        args: vec!["/".to_string()],
        requires_elevation: Some(ElevationPlan {
            tool: ElevationTool::Pkexec,
            command: "pkexec".to_string(),
            args: vec!["fstrim".to_string(), "/".to_string()],
            description: "Trim mounted filesystem".to_string(),
            requires_tty: false,
            target_program: "fstrim".to_string(),
            target_args: vec!["/".to_string()],
            supports_password_stdin: false,
        }),
    });
    assert!(is_elevated_ipc_rejected(&CoreCommand::ApplyOptimization {
        recommendation: Box::new(elev_cmd_opt),
        dry_run: true,
        credential: ElevationCredential::NativePrompt,
    }));

    let advisory_opt = sample_opt(OptimizationAction::Advisory {
        manual_steps: vec!["Check bios".to_string()],
        docs_hint: None,
    });
    assert!(!is_elevated_ipc_rejected(&CoreCommand::ApplyOptimization {
        recommendation: Box::new(advisory_opt.clone()),
        dry_run: true,
        credential: ElevationCredential::NativePrompt,
    }));

    // 2. Raw IPC frame checks against running server.
    let (mut reader, mut w) = raw_handshake(&endpoint).await;

    for (req_id, cmd) in [
        (
            10u64,
            CoreCommand::CompactWslVhdx {
                prune_docker: false,
                distros: Vec::new(),
            },
        ),
        (
            11u64,
            CoreCommand::UninstallApp {
                app_identifier: "some-app".to_string(),
                remnants_only: false,
                mode: DeletionMode::DryRun,
                keep_data: false,
                selected_remnant_paths: None,
                credential: Default::default(),
                allow_permanent_for_elevated: false,
            },
        ),
        (
            12u64,
            CoreCommand::ApplyOptimization {
                recommendation: Box::new(non_elev_cmd_opt),
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            },
        ),
    ] {
        write_frame(
            &mut w,
            &ClientFrame::Execute {
                req_id,
                cmd: Box::new(cmd),
            },
        )
        .await
        .expect("write rejected frame");
        let reply = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect("read reply")
            .expect("frame");
        assert!(
            matches!(
                reply,
                ServerFrame::CommandDone {
                    req_id: r,
                    ok: false,
                    error: Some(ref msg),
                } if r == req_id && msg.contains("rejected over daemon IPC")
            ),
            "expected IPC rejection for req_id={req_id}, got {reply:?}"
        );
    }

    // RunCustomDiskHook with unregistered hook_id over IPC must fail!
    write_frame(
        &mut w,
        &ClientFrame::Execute {
            req_id: 13,
            cmd: Box::new(CoreCommand::RunCustomDiskHook {
                hook_id: "unregistered".to_string(),
                command_template: "ls %p".to_string(),
                target_path: tmp.path().to_path_buf(),
            }),
        },
    )
    .await
    .expect("write unregistered hook");
    let hook_reply = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .expect("hook reply")
        .expect("frame");
    assert!(
        matches!(
            hook_reply,
            ServerFrame::CommandDone {
                req_id: 13,
                ok: false,
                error: Some(_),
            }
        ),
        "expected unregistered RunCustomDiskHook rejection, got {hook_reply:?}"
    );

    // Advisory ApplyOptimization still succeeds over IPC.
    write_frame(
        &mut w,
        &ClientFrame::Execute {
            req_id: 14,
            cmd: Box::new(CoreCommand::ApplyOptimization {
                recommendation: Box::new(advisory_opt),
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            }),
        },
    )
    .await
    .expect("write advisory");
    let ev = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .expect("read ev")
        .expect("frame");
    assert!(matches!(ev, ServerFrame::Event { req_id: 14, .. }));
    let done = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .expect("read done")
        .expect("frame");
    assert!(matches!(
        done,
        ServerFrame::CommandDone {
            req_id: 14,
            ok: true,
            ..
        }
    ));

    drop(w);
    drop(reader);
    shutdown.cancel();
    handle.await.expect("join").expect("clean exit");
}

#[tokio::test]
async fn core28_and_routing_execute_in_ram_and_elevated_commands_without_ipc() {
    let tmp = TempDir::new().expect("tempdir");
    let (paths, _) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "core28_local_routing");

    let mut listener = DaemonListener::bind(&ep).await.expect("bind mock listener");
    let ep_sock = ep.socket_path.display().to_string();
    let srv_paths = paths.clone();
    let ipc_exec_saw_forbidden = Arc::new(AtomicBool::new(false));
    let ipc_exec_flag = Arc::clone(&ipc_exec_saw_forbidden);
    let loaded_session_id = "loaded-raid-session-42".to_string();
    let loaded_sid_srv = loaded_session_id.clone();

    let srv_task = tokio::spawn(async move {
        let stream = listener.accept().await.expect("accept");
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let hello = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("hello")
            .expect("frame");
        assert!(matches!(hello, ClientFrame::Hello { .. }));
        write_frame(
            &mut w,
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
                socket_path: ep_sock,
                profile: Box::new(test_profile()),
                config: Box::new(BroomieConfig::default()),
                paths: Box::new(srv_paths),
                passwordless_elevation: false,
            },
        )
        .await
        .expect("welcome");

        while let Ok(Some(frame)) = read_frame::<_, ClientFrame>(&mut reader).await {
            if let ClientFrame::Execute { req_id, cmd } = frame {
                match *cmd {
                    CoreCommand::LoadRecoverySession { .. } => {
                        let summary = RecoverySessionSummary {
                            id: loaded_sid_srv.clone(),
                            source_path: "raid://raid-from-disk".to_string(),
                            source_kind: "Image".to_string(),
                            filesystem: "NTFS".to_string(),
                            scan_mode: "UnusedOnly".to_string(),
                            tier_mask: 12,
                            total_bytes: 65536,
                            scanned_bytes: 65536,
                            status: "Completed".to_string(),
                            bad_ranges: Vec::new(),
                            candidate_count: 0,
                            created_at_ms: 0,
                            updated_at_ms: 0,
                        };
                        write_frame(
                            &mut w,
                            &ServerFrame::Event {
                                req_id,
                                event: Box::new(CoreEvent::RecoverySessionLoaded {
                                    session: Box::new(summary),
                                    candidates: Vec::new(),
                                    virtual_tree: Vec::new(),
                                }),
                            },
                        )
                        .await
                        .expect("loaded event");
                        write_frame(
                            &mut w,
                            &ServerFrame::CommandDone {
                                req_id,
                                ok: true,
                                error: None,
                            },
                        )
                        .await
                        .expect("done");
                    }
                    _ => {
                        ipc_exec_flag.store(true, Ordering::SeqCst);
                        write_frame(
                            &mut w,
                            &ServerFrame::CommandDone {
                                req_id,
                                ok: false,
                                error: Some("unexpected IPC execution".to_string()),
                            },
                        )
                        .await
                        .expect("err done");
                    }
                }
            }
        }
        listener.cleanup();
    });

    let client = connect_existing(&ep, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("running");

    // Create two small RAID member files and run ScanVirtualRaid { run_scan: true } locally.
    let m0 = tmp.path().join("raid0.img");
    let m1 = tmp.path().join("raid1.img");
    std::fs::write(&m0, vec![0u8; 64 * 1024]).expect("write m0");
    std::fs::write(&m1, vec![0u8; 64 * 1024]).expect("write m1");

    let (tx, mut rx) = mpsc::channel(16);
    client
        .execute(
            CoreCommand::ScanVirtualRaid {
                config: VirtualRaidConfig {
                    level: VirtualRaidLevel::Raid0,
                    layout: VirtualRaidLayout::LeftSymmetric,
                    chunk_size_bytes: 4096,
                    sector_size: 512,
                    members: vec![
                        VirtualRaidMemberSpec {
                            slot_index: 0,
                            path: Some(m0),
                            data_offset_bytes: 0,
                            member_size_bytes: None,
                        },
                        VirtualRaidMemberSpec {
                            slot_index: 1,
                            path: Some(m1),
                            data_offset_bytes: 0,
                            member_size_bytes: None,
                        },
                    ],
                    raid10_copies: 2,
                    array_size_bytes: None,
                },
                mode: Some(ScanMode::UnusedOnly),
                categories: Vec::new(),
                unlocked_session_id: None,
                run_scan: true,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("ScanVirtualRaid runs locally");

    let mut raid_sid = None;
    let mut scan_sid = None;
    while let Ok(ev) = rx.try_recv() {
        match ev {
            CoreEvent::VirtualRaidReady { session_id, .. } => raid_sid = Some(session_id),
            CoreEvent::RecoveryScanCompleted { session_id, .. } => scan_sid = Some(session_id),
            _ => {}
        }
    }
    let raid_sid = raid_sid.expect("raid session id");
    let scan_sid = scan_sid.expect("scan session id");

    // 1. Preview & Export using scan_sid (with unlocked_session_id: None) must route locally, never over IPC.
    let (tx_prev, _rx_prev) = mpsc::channel(4);
    let prev_res = client
        .execute(
            CoreCommand::PreviewRecoveryCandidate {
                session_id: scan_sid.clone(),
                candidate_id: 999_999,
                unlocked_session_id: None,
            },
            tx_prev,
            CancellationToken::new(),
        )
        .await;
    assert!(
        prev_res.is_err(),
        "missing candidate id should fail locally, not succeed"
    );
    assert!(
        !ipc_exec_saw_forbidden.load(Ordering::SeqCst),
        "PreviewRecoveryCandidate for local raid session must not hit IPC"
    );

    let (tx_exp, _rx_exp) = mpsc::channel(4);
    let exp_res = client
        .execute(
            CoreCommand::ExportRecoveryCandidates {
                session_id: scan_sid,
                candidate_ids: vec![999_999],
                dest_dir: tmp.path().join("export"),
                conflict_policy: ConflictPolicy::Skip,
                allow_unknown_destination: true,
                dry_run: true,
                unlocked_session_id: None,
            },
            tx_exp,
            CancellationToken::new(),
        )
        .await;
    assert!(exp_res.is_err());
    assert!(
        !ipc_exec_saw_forbidden.load(Ordering::SeqCst),
        "ExportRecoveryCandidates for local raid session must not hit IPC"
    );

    // 2. ReadRecoverySourceHex and SearchLostPartitions for raid:// and unlocked:// must route locally.
    for uri in [
        format!("raid://{raid_sid}"),
        "unlocked://nonexistent-id".to_string(),
    ] {
        let (tx_hex, _rx_hex) = mpsc::channel(4);
        drop(
            client
                .execute(
                    CoreCommand::ReadRecoverySourceHex {
                        source_path: PathBuf::from(&uri),
                        offset: 0,
                        length: 32,
                    },
                    tx_hex,
                    CancellationToken::new(),
                )
                .await,
        );
        let (tx_lost, _rx_lost) = mpsc::channel(4);
        drop(
            client
                .execute(
                    CoreCommand::SearchLostPartitions {
                        source_path: PathBuf::from(&uri),
                    },
                    tx_lost,
                    CancellationToken::new(),
                )
                .await,
        );
    }
    assert!(
        !ipc_exec_saw_forbidden.load(Ordering::SeqCst),
        "ReadRecoverySourceHex / SearchLostPartitions for raid:// / unlocked:// must not hit IPC"
    );

    // 3. LoadRecoverySession over IPC for a `raid://` source registers session_id so Preview routes locally.
    let (tx_load, _rx_load) = mpsc::channel(4);
    client
        .execute(
            CoreCommand::LoadRecoverySession {
                session_id: loaded_session_id.clone(),
                category: None,
                recoverability: None,
                search: None,
                limit: 10,
                offset: 0,
            },
            tx_load,
            CancellationToken::new(),
        )
        .await
        .expect("LoadRecoverySession");
    let (tx_prev2, _rx_prev2) = mpsc::channel(4);
    drop(
        client
            .execute(
                CoreCommand::PreviewRecoveryCandidate {
                    session_id: loaded_session_id,
                    candidate_id: 1,
                    unlocked_session_id: None,
                },
                tx_prev2,
                CancellationToken::new(),
            )
            .await,
    );
    assert!(
        !ipc_exec_saw_forbidden.load(Ordering::SeqCst),
        "PreviewRecoveryCandidate after LoadRecoverySession(raid://) must route locally"
    );

    // 4. CompactWslVhdx, UninstallApp(remnants_only:false), and non-elevated Command ApplyOptimization route locally.
    let (tx_wsl, _rx_wsl) = mpsc::channel(4);
    drop(
        client
            .execute(
                CoreCommand::CompactWslVhdx {
                    prune_docker: false,
                    distros: Vec::new(),
                },
                tx_wsl,
                CancellationToken::new(),
            )
            .await,
    );
    let (tx_uninst, _rx_uninst) = mpsc::channel(4);
    drop(
        client
            .execute(
                CoreCommand::UninstallApp {
                    app_identifier: "nonexistent-pkg-id".to_string(),
                    remnants_only: false,
                    mode: DeletionMode::DryRun,
                    keep_data: false,
                    selected_remnant_paths: None,
                    credential: Default::default(),
                    allow_permanent_for_elevated: false,
                },
                tx_uninst,
                CancellationToken::new(),
            )
            .await,
    );
    let (tx_opt, _rx_opt) = mpsc::channel(4);
    drop(
        client
            .execute(
                CoreCommand::ApplyOptimization {
                    recommendation: Box::new(sample_opt(OptimizationAction::Command {
                        program: "python3".to_string(),
                        args: vec!["-V".to_string()],
                        requires_elevation: None,
                    })),
                    dry_run: true,
                    credential: ElevationCredential::NativePrompt,
                },
                tx_opt,
                CancellationToken::new(),
            )
            .await,
    );
    assert!(
        !ipc_exec_saw_forbidden.load(Ordering::SeqCst),
        "CompactWslVhdx / UninstallApp(!remnants_only) / ApplyOptimization(Command) must route locally"
    );

    drop(client);
    srv_task.await.expect("srv task");
}

#[tokio::test]
async fn core29_concurrent_client_cap_enforced_and_recovers() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, backend) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "client_cap");
    let shutdown = CancellationToken::new();

    let server = DaemonServer::bind_with_options(
        DaemonServerConfig {
            endpoint: ep.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        },
        backend,
        None,
        shutdown.clone(),
    )
    .await
    .expect("bind")
    .with_limits_for_test(2, 4, 2);
    let srv_handle = tokio::spawn(async move { server.serve().await });

    let c1 = connect_existing(&ep, ClientKind::Cli)
        .await
        .expect("c1 ok")
        .expect("running");
    let c2 = connect_existing(&ep, ClientKind::Cli)
        .await
        .expect("c2 ok")
        .expect("running");

    let c3_res = connect_existing(&ep, ClientKind::Cli).await;
    assert!(
        c3_res.is_err(),
        "3rd concurrent client above cap=2 must be rejected"
    );

    // Dropping c1 frees a permit; waiting briefly lets server drop handler release permit.
    drop(c1);
    let mut c3_recovered = None;
    for _ in 0..40 {
        if let Ok(Some(client)) = connect_existing(&ep, ClientKind::Cli).await {
            c3_recovered = Some(client);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let c3 = c3_recovered.expect("3rd client succeeds after slot frees");
    let status = c3.daemon_status().await.expect("status");
    assert!(status.connected_clients <= 2);

    drop(c2);
    drop(c3);
    shutdown.cancel();
    srv_handle.await.expect("join").expect("clean exit");
}

#[tokio::test]
async fn core38_config_updates_sync_across_ipc_local_backend_and_fallback() {
    let tmp = TempDir::new().expect("tempdir");
    let (_paths, backend) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "config_sync");
    let shutdown = CancellationToken::new();
    let handle = start_bound_server(ep.clone(), Arc::clone(&backend), shutdown.clone()).await;

    let spawn_count = Arc::new(AtomicUsize::new(0));
    let spawns_c = Arc::clone(&spawn_count);
    let cfg = DaemonClientConfig {
        endpoint: ep.clone(),
        client_kind: ClientKind::Cli,
        auto_spawn: true,
        idle_timeout_secs: None,
        spawn_exe: None,
        connect_timeout: Duration::from_secs(2),
    };
    let client = connect_or_fallback_with_shared_spawner(cfg, build_id(), move |_| {
        spawns_c.fetch_add(1, Ordering::SeqCst);
        Err(BroomieError::Other("no respawn in test".to_string()))
    })
    .await
    .expect("connect");

    // 1. Initialize local_elevation_backend via a local-routed dry-run command, then SaveConfig over IPC.
    let (tx0, _rx0) = mpsc::channel(4);
    client
        .execute(
            CoreCommand::CleanItemsElevated {
                items: Vec::new(),
                mode: DeletionMode::DryRun,
                allow_active: false,
                credential: ElevationCredential::NativePrompt,
                allow_permanent_for_elevated: false,
            },
            tx0,
            CancellationToken::new(),
        )
        .await
        .expect("init local backend");

    let mut cfg1 = client.config();
    cfg1.keep_latest_sdk_count = 7;
    cfg1.custom_disk_hooks.push(CustomDiskActionHook {
        id: "sync-hook".to_string(),
        label: "Sync Hook".to_string(),
        command_template: "ls %p".to_string(),
        dry_run_supported: true,
    });
    let (tx1, _rx1) = mpsc::channel(4);
    client
        .execute(
            CoreCommand::SaveConfig(Box::new(cfg1.clone())),
            tx1,
            CancellationToken::new(),
        )
        .await
        .expect("SaveConfig over IPC");
    assert_eq!(client.config().keep_latest_sdk_count, 7);

    // 2. Shut down daemon -> drive client into LocalFallback -> SaveConfig updates client.config()!
    let (accepted, _) = client
        .request_shutdown(true, false)
        .await
        .expect("shutdown ack");
    assert!(accepted);
    handle.await.expect("join").expect("clean exit");

    // Force client into LocalFallback by failing one IPC call (auto-spawner returns Err).
    let (tx_probe, _rx_probe) = mpsc::channel(4);
    client
        .execute(
            CoreCommand::DetectPlatform,
            tx_probe,
            CancellationToken::new(),
        )
        .await
        .expect("falls back locally");

    let mut cfg2 = client.config();
    cfg2.keep_latest_sdk_count = 11;
    let (tx2, _rx2) = mpsc::channel(4);
    client
        .execute(
            CoreCommand::SaveConfig(Box::new(cfg2)),
            tx2,
            CancellationToken::new(),
        )
        .await
        .expect("SaveConfig in LocalFallback");
    assert_eq!(
        client.config().keep_latest_sdk_count,
        11,
        "SaveConfig in LocalFallback must update session.config"
    );
}

#[tokio::test]
async fn core39_protocol_version_classifiers_and_cancel_during_reconnect() {
    let tmp = TempDir::new().expect("tempdir");
    let (paths, backend) = isolated_backend(&tmp);
    let ep = isolated_endpoint(&tmp, "core39_proto");

    // 1. Classifier invariants: CreateDiskImage (bg-allowed mutating) & EvaluateTriggersNow (bg-disallowed mutating).
    let disk_img = CoreCommand::CreateDiskImage {
        source_path: tmp.path().join("src.img"),
        dest_img_path: tmp.path().join("dst.img"),
        resume_map_path: None,
        allow_unknown_destination: true,
    };
    assert!(is_background_job_allowed(&disk_img));
    assert!(is_mutating_command(&disk_img));
    assert!(!is_idempotent_retryable_command(&disk_img));

    assert!(!is_background_job_allowed(
        &CoreCommand::EvaluateTriggersNow
    ));
    assert!(is_mutating_command(&CoreCommand::EvaluateTriggersNow));
    assert!(!is_idempotent_retryable_command(
        &CoreCommand::EvaluateTriggersNow
    ));

    // 2. Server rejects mismatched Hello protocol_version and rejects SubmitJob for EvaluateTriggersNow / CleanItems.
    let shutdown = CancellationToken::new();
    let srv_handle = start_bound_server(ep.clone(), backend, shutdown.clone()).await;

    let bad_stream = connect_stream(&ep).await.expect("connect");
    let (r, mut w) = tokio::io::split(bad_stream);
    let mut bad_reader = BufReader::new(r);
    write_frame(
        &mut w,
        &ClientFrame::Hello {
            protocol_version: DAEMON_PROTOCOL_VERSION + 99,
            binary_version: "99.0.0".to_string(),
            build_id: "mismatch".to_string(),
            client_kind: ClientKind::Cli,
            storage_schema_version: Some(LATEST_SCHEMA_VERSION),
        },
    )
    .await
    .expect("write bad hello");
    let bad_reply = read_frame::<_, ServerFrame>(&mut bad_reader)
        .await
        .expect("read err")
        .expect("err frame");
    assert!(
        matches!(bad_reply, ServerFrame::Error { req_id: None, ref message } if message.contains("protocol version")),
        "expected protocol mismatch error, got {bad_reply:?}"
    );
    drop(w);
    drop(bad_reader);

    let client = connect_existing(&ep, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("running");
    let clean_cmd = CoreCommand::CleanItems {
        items: Vec::new(),
        mode: DeletionMode::DryRun,
        allow_active: false,
    };
    assert!(
        client
            .submit_background_job("clean", clean_cmd)
            .await
            .is_err(),
        "SubmitJob must reject mutating CleanItems"
    );
    assert!(
        client
            .submit_background_job("trig", CoreCommand::EvaluateTriggersNow)
            .await
            .is_err(),
        "SubmitJob must reject EvaluateTriggersNow"
    );
    drop(client);
    shutdown.cancel();
    srv_handle.await.expect("join").expect("clean exit");

    // 3. Client rejects Welcome with wrong protocol_version (connect_existing, prepare_daemon_for_self_update, and connect_or_spawn never kills newer protocol).
    let ep_future = isolated_endpoint(&tmp, "future_proto");
    let mut future_listener = DaemonListener::bind(&ep_future).await.expect("bind");
    let ep_future_str = ep_future.socket_path.display().to_string();
    let future_paths = paths.clone();
    let future_srv = tokio::spawn(async move {
        for _ in 0..3 {
            let stream = future_listener.accept().await.expect("accept");
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::new(r);
            let _hello = read_frame::<_, ClientFrame>(&mut reader)
                .await
                .expect("hello");
            write_frame(
                &mut w,
                &ServerFrame::Welcome {
                    protocol_version: DAEMON_PROTOCOL_VERSION + 1,
                    binary_version: env!("CARGO_PKG_VERSION").to_string(),
                    build_id: "future:proto".to_string(),
                    storage_schema_version: Some(LATEST_SCHEMA_VERSION),
                    pid: 88_888,
                    uptime_secs: 1,
                    persistent: false,
                    idle_timeout_secs: None,
                    active_jobs: 0,
                    active_mutating_tasks: 0,
                    socket_path: ep_future_str.clone(),
                    profile: Box::new(test_profile()),
                    config: Box::new(BroomieConfig::default()),
                    paths: Box::new(future_paths.clone()),
                    passwordless_elevation: false,
                },
            )
            .await
            .expect("welcome");
            // Ensure client never sends DaemonShutdown to the newer-protocol daemon!
            let next = tokio::time::timeout(
                Duration::from_millis(200),
                read_frame::<_, ClientFrame>(&mut reader),
            )
            .await;
            if let Ok(Ok(Some(other))) = next {
                panic!("client must not send RPC {other:?} on mismatched protocol");
            }
        }
        future_listener.cleanup();
    });

    assert!(connect_existing(&ep_future, ClientKind::Cli).await.is_err());
    assert!(
        prepare_daemon_for_self_update(&ep_future, false, None, None)
            .await
            .is_err()
    );
    let spawn_err = connect_or_spawn_with_spawner(
        DaemonClientConfig {
            endpoint: ep_future.clone(),
            client_kind: ClientKind::Cli,
            auto_spawn: true,
            idle_timeout_secs: None,
            spawn_exe: None,
            connect_timeout: Duration::from_secs(1),
        },
        build_id(),
        |_| Ok(()),
    )
    .await;
    assert!(matches!(
        spawn_err,
        Err(BroomieError::DaemonBuildMismatch { .. })
    ));
    future_srv.await.expect("future srv");

    // 4. Cancelling during reconnect after a dropped mutating command returns Cancelled immediately.
    let ep_drop = isolated_endpoint(&tmp, "cancel_reconnect");
    let mut drop_listener = DaemonListener::bind(&ep_drop).await.expect("bind drop");
    let ep_drop_str = ep_drop.socket_path.display().to_string();
    let drop_paths = paths;
    let saw_exec = Arc::new(tokio::sync::Notify::new());
    let saw_exec_srv = Arc::clone(&saw_exec);
    let drop_srv = tokio::spawn(async move {
        let stream = drop_listener.accept().await.expect("accept");
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);
        let _hello = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("hello");
        write_frame(
            &mut w,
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
                socket_path: ep_drop_str,
                profile: Box::new(test_profile()),
                config: Box::new(BroomieConfig::default()),
                paths: Box::new(drop_paths),
                passwordless_elevation: false,
            },
        )
        .await
        .expect("welcome");
        let frame = read_frame::<_, ClientFrame>(&mut reader)
            .await
            .expect("exec")
            .expect("frame");
        assert!(matches!(frame, ClientFrame::Execute { .. }));
        saw_exec_srv.notify_one();
        // Drop connection without replying while mutating command was in-flight.
        drop(w);
        drop(reader);
        drop_listener.cleanup();
    });

    // Use a shared spawner that holds reconnect open via `connect_timeout` polling (without spawning real binary).
    let spawn_calls = Arc::new(AtomicUsize::new(0));
    let spawn_calls_c = Arc::clone(&spawn_calls);
    let drop_client = connect_or_spawn_with_shared_spawner(
        DaemonClientConfig {
            endpoint: ep_drop,
            client_kind: ClientKind::Cli,
            auto_spawn: true,
            idle_timeout_secs: None,
            spawn_exe: None,
            connect_timeout: Duration::from_secs(10),
        },
        build_id(),
        move |_| {
            spawn_calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )
    .await
    .expect("initial connect");

    let cancel_tok = CancellationToken::new();
    let cancel_bg = cancel_tok.clone();
    tokio::spawn(async move {
        saw_exec.notified().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel_bg.cancel();
    });
    let (tx_mut, _rx_mut) = mpsc::channel(4);
    let mut_res = tokio::time::timeout(
        Duration::from_secs(2),
        drop_client.execute(
            CoreCommand::ClearDiagnosticLogs {
                cleared_after: None,
            },
            tx_mut,
            cancel_tok,
        ),
    )
    .await
    .expect("must not hang waiting for reconnect after cancellation");
    assert!(
        matches!(mut_res, Err(BroomieError::Cancelled)),
        "expected Cancelled when cancelled during dropped mutating reconnect, got {mut_res:?}"
    );
    drop_srv.await.expect("drop srv");
}

async fn roundtrip_server_frame_ndjson(frame: &ServerFrame) -> ServerFrame {
    let mut buf = Vec::new();
    write_frame(&mut buf, frame)
        .await
        .expect("write ServerFrame NDJSON");
    let mut reader = BufReader::new(std::io::Cursor::new(buf));
    let parsed = read_frame::<_, ServerFrame>(&mut reader)
        .await
        .expect("read ServerFrame NDJSON must not fail with i128 is not supported")
        .expect("expected non-EOF ServerFrame");

    let json = serde_json::to_string(frame).expect("serialize ServerFrame to JSON string");
    let _reparsed: ServerFrame =
        serde_json::from_str(&json).expect("deserialize ServerFrame from JSON string");
    parsed
}

async fn roundtrip_client_frame_ndjson(frame: &ClientFrame) -> ClientFrame {
    let mut buf = Vec::new();
    write_frame(&mut buf, frame)
        .await
        .expect("write ClientFrame NDJSON");
    let mut reader = BufReader::new(std::io::Cursor::new(buf));
    let parsed = read_frame::<_, ClientFrame>(&mut reader)
        .await
        .expect("read ClientFrame NDJSON")
        .expect("expected non-EOF ClientFrame");

    let json = serde_json::to_string(frame).expect("serialize ClientFrame to JSON string");
    let _reparsed: ClientFrame =
        serde_json::from_str(&json).expect("deserialize ClientFrame from JSON string");
    parsed
}

#[tokio::test]
async fn daemon_ndjson_roundtrips_all_startup_events_and_i128_frames_end_to_end() {
    use broomie_core::ScanSummary;
    use broomie_core::analyzer::{
        DiskPathDelta, DiskSnapshotDiff, VolumeSpaceBreakdown, reconcile_volume_space,
    };
    use broomie_core::daemon::protocol::{BackgroundJobInfo, BackgroundJobState, DaemonStatusInfo};
    use chrono::Utc;

    let tmp = TempDir::new().expect("tempdir");
    let (paths, real_backend) = isolated_backend(&tmp);
    std::fs::write(paths.home.join("sample.log"), b"hello broomie").expect("write sample file");

    // 1. Round-trip every ClientFrame variant and representative CoreCommands.
    let client_frames = vec![
        ClientFrame::Hello {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: build_id().to_string(),
            client_kind: ClientKind::Gui,
            storage_schema_version: Some(LATEST_SCHEMA_VERSION),
        },
        ClientFrame::Execute {
            req_id: 1,
            cmd: Box::new(CoreCommand::SampleResources),
        },
        ClientFrame::Execute {
            req_id: 2,
            cmd: Box::new(CoreCommand::InspectVolumeSpaceBreakdown {
                root: paths.home.clone(),
                scanned_bytes: 12_345,
                cloud_apparent_bytes: 67_890,
            }),
        },
        ClientFrame::Execute {
            req_id: 3,
            cmd: Box::new(CoreCommand::DiffDiskSnapshots {
                before_id: "snap-1".to_string(),
                after_id: Some("snap-2".to_string()),
                root: Some(paths.home.clone()),
                max_entries: 50,
            }),
        },
        ClientFrame::Cancel { req_id: 4 },
        ClientFrame::SubmitJob {
            req_id: 5,
            label: "disk-scan".to_string(),
            cmd: Box::new(CoreCommand::ScanDisk {
                root: paths.home.clone(),
                max_depth: Some(3),
            }),
        },
        ClientFrame::ListJobs { req_id: 6 },
        ClientFrame::AttachJob {
            req_id: 7,
            job_id: "job-1".to_string(),
        },
        ClientFrame::CancelJob {
            req_id: 8,
            job_id: "job-1".to_string(),
        },
        ClientFrame::DaemonStatus { req_id: 9 },
        ClientFrame::DaemonShutdown {
            req_id: 10,
            graceful: true,
            force: false,
        },
    ];
    for frame in &client_frames {
        let _ = roundtrip_client_frame_ndjson(frame).await;
    }

    // 2. Round-trip all ServerFrame control variants + all startup/scan CoreEvents from MockCoreBackend.
    let job_info = BackgroundJobInfo {
        job_id: "job-1".to_string(),
        label: "scan".to_string(),
        state: BackgroundJobState::Completed,
        started_at: Utc::now(),
        finished_at: Some(Utc::now()),
        event_count: 12,
        error: None,
        dedup_key: None,
    };
    let control_frames = vec![
        ServerFrame::Welcome {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            build_id: build_id().to_string(),
            storage_schema_version: Some(LATEST_SCHEMA_VERSION),
            pid: std::process::id(),
            uptime_secs: 42,
            persistent: false,
            idle_timeout_secs: Some(300),
            active_jobs: 1,
            active_mutating_tasks: 0,
            socket_path: "/tmp/broomie-test.sock".to_string(),
            profile: Box::new(test_profile()),
            config: Box::new(BroomieConfig::default()),
            paths: Box::new(paths.clone()),
            passwordless_elevation: false,
        },
        ServerFrame::CommandDone {
            req_id: 1,
            ok: true,
            error: None,
        },
        ServerFrame::JobSubmitted {
            req_id: 2,
            job: job_info.clone(),
        },
        ServerFrame::JobsList {
            req_id: 3,
            jobs: vec![job_info.clone()],
        },
        ServerFrame::JobDone {
            req_id: 4,
            job: job_info,
        },
        ServerFrame::JobCancelled {
            req_id: 5,
            job_id: "job-1".to_string(),
            cancelled: true,
        },
        ServerFrame::Status {
            req_id: 6,
            status: DaemonStatusInfo {
                pid: std::process::id(),
                binary_version: env!("CARGO_PKG_VERSION").to_string(),
                build_id: build_id().to_string(),
                protocol_version: DAEMON_PROTOCOL_VERSION,
                uptime_secs: 42,
                persistent: false,
                idle_timeout_secs: Some(300),
                connected_clients: 1,
                active_commands: 0,
                active_jobs: 0,
                total_jobs: 1,
                sentinel_embedded: false,
                socket_path: "/tmp/broomie-test.sock".to_string(),
                warm_telemetry_ready: true,
            },
        },
        ServerFrame::ShutdownAck {
            req_id: 7,
            accepted: true,
            reason: "ok".to_string(),
        },
        ServerFrame::Error {
            req_id: Some(8),
            message: "synthetic error".to_string(),
        },
    ];
    for frame in &control_frames {
        let _ = roundtrip_server_frame_ndjson(frame).await;
    }

    #[cfg(feature = "test-support")]
    {
        let mock = broomie_core::MockCoreBackend::new();
        let startup_cmds = vec![
            CoreCommand::DetectPlatform,
            CoreCommand::ScanCleaners {
                profile: broomie_core::ScanProfile::Quick,
                filter: None,
                idle_days_override: None,
                include_recent_projects: false,
                sweep_days: None,
            },
            CoreCommand::SampleResources,
            CoreCommand::SampleHardwareHealth,
            CoreCommand::SampleDeepSensors,
            CoreCommand::SamplePredictiveSmart,
            CoreCommand::ScanAgents,
            CoreCommand::ScanAgentUsage {
                persist_offsets: false,
            },
            CoreCommand::ScanDisk {
                root: paths.home.clone(),
                max_depth: Some(3),
            },
            CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
            CoreCommand::EvaluateSmartCareContext {
                policy_override: None,
            },
            CoreCommand::InspectVolumeSpaceBreakdown {
                root: paths.home.clone(),
                scanned_bytes: 1024 * 1024 * 1024,
                cloud_apparent_bytes: 512 * 1024 * 1024,
            },
            CoreCommand::BuildCausalForensicsGraph { since_hours: 24 },
            CoreCommand::GetHelperStatus,
        ];

        let mut req_id = 100u64;
        for cmd in startup_cmds {
            req_id += 1;
            let (tx, mut rx) = mpsc::channel(64);
            mock.execute(cmd, tx, CancellationToken::new())
                .await
                .expect("mock execute");
            let mut saw_event = false;
            while let Some(ev) = rx.recv().await {
                saw_event = true;
                let srv_ev = ServerFrame::Event {
                    req_id,
                    event: Box::new(ev.clone()),
                };
                let _ = roundtrip_server_frame_ndjson(&srv_ev).await;
                let job_ev = ServerFrame::JobEvent {
                    req_id,
                    job_id: "job-startup".to_string(),
                    event: Box::new(ev),
                };
                let _ = roundtrip_server_frame_ndjson(&job_ev).await;
            }
            assert!(saw_event, "expected at least one event for req_id={req_id}");
        }
    }

    // 3. Explicit extreme i128 payloads inside ServerFrame::Event (including negative & >u64::MAX).
    for delta in [
        i128::MIN,
        i128::from(i64::MIN) - 1,
        -22_000_000_000,
        0,
        22_000_000_000,
        i128::from(u64::MAX) + 1,
        i128::MAX,
    ] {
        let mut rec = reconcile_volume_space(100, 40, 60, 20, 10, 10, 0, 0, 5);
        rec.sparse_clone_hardlink_delta_bytes = delta;
        let vsb = VolumeSpaceBreakdown {
            mount_point: paths.home.clone(),
            filesystem: "apfs".to_string(),
            total_bytes: 500,
            used_bytes: 100,
            available_bytes: 400,
            scanned_bytes: 40,
            purgeable_bytes: 10,
            apfs_local_snapshots_bytes: 20,
            apfs_snapshots: Vec::new(),
            container_other_volumes_bytes: 10,
            unreadable_or_hidden_bytes: 20,
            cloud_placeholder_apparent_bytes: 5,
            notes: Vec::new(),
            btrfs_audit: None,
            reconciliation: Some(rec),
            ..Default::default()
        };
        let parsed_vsb = roundtrip_server_frame_ndjson(&ServerFrame::Event {
            req_id: 900,
            event: Box::new(CoreEvent::VolumeSpaceBreakdownReady(Box::new(vsb))),
        })
        .await;
        match parsed_vsb {
            ServerFrame::Event { event, .. } => match *event {
                CoreEvent::VolumeSpaceBreakdownReady(b) => {
                    assert_eq!(
                        b.reconciliation
                            .expect("reconciliation")
                            .sparse_clone_hardlink_delta_bytes,
                        delta
                    );
                }
                other => panic!("unexpected event {other:?}"),
            },
            other => panic!("unexpected frame {other:?}"),
        }

        let diff = DiskSnapshotDiff {
            before_total_bytes: 100,
            after_total_bytes: 200,
            net_delta_bytes: delta,
            top_grew: vec![DiskPathDelta {
                relative_path: "grew.bin".to_string(),
                path: paths.home.join("grew.bin"),
                before_bytes: 10,
                after_bytes: 110,
                delta_bytes: delta,
                is_dir: false,
            }],
            top_shrunk: vec![DiskPathDelta {
                relative_path: "shrunk.bin".to_string(),
                path: paths.home.join("shrunk.bin"),
                before_bytes: 200,
                after_bytes: 50,
                delta_bytes: -150,
                is_dir: false,
            }],
            added_paths: Vec::new(),
            removed_paths: Vec::new(),
        };
        let parsed_diff = roundtrip_server_frame_ndjson(&ServerFrame::Event {
            req_id: 901,
            event: Box::new(CoreEvent::DiskSnapshotDiffReady(Box::new(diff))),
        })
        .await;
        match parsed_diff {
            ServerFrame::Event { event, .. } => match *event {
                CoreEvent::DiskSnapshotDiffReady(d) => {
                    assert_eq!(d.net_delta_bytes, delta);
                    assert_eq!(d.top_grew[0].delta_bytes, delta);
                    assert_eq!(d.top_shrunk[0].delta_bytes, -150);
                }
                other => panic!("unexpected event {other:?}"),
            },
            other => panic!("unexpected frame {other:?}"),
        }
    }

    // 4. Live DaemonServer + DaemonClient IPC execution of InspectVolumeSpaceBreakdown & DiffDiskSnapshots.
    let ep = isolated_endpoint(&tmp, "i128_live_roundtrip");
    let shutdown = CancellationToken::new();
    let srv = start_bound_server(ep.clone(), real_backend, shutdown.clone()).await;
    let client = connect_existing(&ep, ClientKind::Gui)
        .await
        .expect("connect to live daemon")
        .expect("expected live daemon connection");

    let (tx_vsb, mut rx_vsb) = mpsc::channel(8);
    client
        .execute(
            CoreCommand::InspectVolumeSpaceBreakdown {
                root: paths.home.clone(),
                scanned_bytes: 1024,
                cloud_apparent_bytes: 2048,
            },
            tx_vsb,
            CancellationToken::new(),
        )
        .await
        .expect("InspectVolumeSpaceBreakdown over daemon IPC must succeed on generation=1");
    let mut got_vsb = false;
    while let Some(ev) = rx_vsb.recv().await {
        if let CoreEvent::VolumeSpaceBreakdownReady(breakdown) = ev {
            assert!(breakdown.reconciliation.is_some());
            got_vsb = true;
        }
    }
    assert!(got_vsb, "expected VolumeSpaceBreakdownReady over live IPC");

    // Save two disk snapshots and diff them over live daemon IPC.
    let mut snap_ids = Vec::new();
    for idx in 0..2 {
        std::fs::write(
            paths.home.join(format!("snap_{idx}.bin")),
            vec![0xABu8; 4096 * (idx + 1)],
        )
        .expect("write snapshot file");
        let (tx_s, mut rx_s) = mpsc::channel(4);
        client
            .execute(
                CoreCommand::SaveDiskSnapshot {
                    root: paths.home.clone(),
                    label: Some(format!("s{idx}")),
                    max_depth: None,
                },
                tx_s,
                CancellationToken::new(),
            )
            .await
            .expect("SaveDiskSnapshot over live IPC");
        while let Some(ev) = rx_s.recv().await {
            if let CoreEvent::DiskSnapshotSaved(summary) = ev {
                snap_ids.push(summary.id);
            }
        }
    }
    assert_eq!(snap_ids.len(), 2);

    let (tx_d, mut rx_d) = mpsc::channel(4);
    client
        .execute(
            CoreCommand::DiffDiskSnapshots {
                before_id: snap_ids[0].clone(),
                after_id: Some(snap_ids[1].clone()),
                root: Some(paths.home.clone()),
                max_entries: 20,
            },
            tx_d,
            CancellationToken::new(),
        )
        .await
        .expect("DiffDiskSnapshots over live IPC must succeed");
    let mut got_diff = false;
    while let Some(ev) = rx_d.recv().await {
        if let CoreEvent::DiskSnapshotDiffReady(diff) = ev {
            assert_ne!(diff.net_delta_bytes, 0);
            got_diff = true;
        }
    }
    assert!(got_diff, "expected DiskSnapshotDiffReady over live IPC");

    let (tx_scan, mut rx_scan) = mpsc::channel(16);
    client
        .execute(
            CoreCommand::SampleResources,
            tx_scan,
            CancellationToken::new(),
        )
        .await
        .expect("SampleResources over live IPC");
    let mut got_res = false;
    while let Some(ev) = rx_scan.recv().await {
        if matches!(ev, CoreEvent::ResourceTick(_)) {
            got_res = true;
        }
    }
    assert!(got_res, "expected ResourceTick over live IPC");

    // Also confirm ScanSummary round-trip explicitly.
    let _ = roundtrip_server_frame_ndjson(&ServerFrame::Event {
        req_id: 999,
        event: Box::new(CoreEvent::ScanCompleted(ScanSummary {
            profile: broomie_core::ScanProfile::Quick,
            items: Vec::new(),
            total_bytes: 0,
            selected_bytes: 0,
            duration_ms: 1,
        })),
    })
    .await;

    drop(client);
    shutdown.cancel();
    srv.await.expect("server join").expect("server exit");
}
