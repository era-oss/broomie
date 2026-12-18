#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
#[cfg(unix)]
use std::sync::Arc;

use broomie_core::{CoreBackend, CoreCommand, CoreEvent, RealCoreBackend};
use broomie_monitor::{
    FlightBlastRadiusInput, build_flight_session_record, compute_flight_blast_radius,
};
use broomie_platform::StandardPaths;
#[cfg(unix)]
use broomie_platform::{MockProcessBackend, ProcessInfo, ProcessStatus};
use broomie_recovery::{VaultConfig, VaultSnapshotItem, vault_protect_file_with_total};
use broomie_storage::StorageDb;
use chrono::Utc;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn make_paths(root: &Path) -> StandardPaths {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    fs::create_dir_all(&paths.data_dir).expect("mkdir data_dir");
    paths
}

fn seed_flight_session(
    paths: &StandardPaths,
    session_id: &str,
    pid: u32,
    cwd: Option<&Path>,
    entries: Vec<VaultSnapshotItem>,
) {
    let checkpoint_json = serde_json::to_string(&entries).expect("serialize entries");
    let blast = compute_flight_blast_radius(&FlightBlastRadiusInput {
        session_id: session_id.to_string(),
        pid,
        harness_id: "claude".to_string(),
        autonomy_flags: vec!["--yolo".to_string()],
        cwd: cwd.map(Path::to_path_buf),
        total_tokens: 1000,
        estimated_usd: 0.05,
        disk_written_bytes: 32,
        outbound_sockets: 0,
        files_mutated: 1,
        existing_timeline: Vec::new(),
        now: Utc::now(),
    });
    let rec =
        build_flight_session_record(&blast, Utc::now(), None, "checkpointed", checkpoint_json)
            .expect("build record");
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    db.upsert_agent_flight_session(&rec)
        .expect("upsert flight session");
}

#[cfg(unix)]
#[tokio::test]
async fn flight_rewind_blocks_dotdot_and_symlink_escapes_and_symlink_cwd() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_paths(tmp.path());
    let workspace = paths.home.join("workspace");
    let outside_dir = paths.home.join("outside");
    fs::create_dir_all(&workspace).expect("mkdir workspace");
    fs::create_dir_all(&outside_dir).expect("mkdir outside");

    let canonical_ws = fs::canonicalize(&workspace).expect("canon ws");
    let tracked = canonical_ws.join("main.rs");
    fs::write(&tracked, b"original\n").expect("write tracked");
    let outside_secret = outside_dir.join("secret.txt");
    fs::write(&outside_secret, b"OUTSIDE_UNTOUCHED").expect("write outside");

    let flight_vault_root = paths.data_dir.join("flight_vault");
    fs::create_dir_all(&flight_vault_root).expect("mkdir flight_vault");
    let vault_cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![canonical_ws.clone()],
        max_total_bytes: 10 * 1024 * 1024,
        retention_days: 7,
        vault_root: flight_vault_root,
        allow_hardlink_mode: false,
    };
    let protected = vault_protect_file_with_total(&tracked, &canonical_ws, &vault_cfg, 0, &[])
        .expect("protect tracked");
    let base_entry = protected.outcome.entry;

    // Symlink dir inside cwd pointing outside, and symlink leaf inside cwd pointing outside
    let link_dir = canonical_ws.join("escape_dir");
    std::os::unix::fs::symlink(&outside_dir, &link_dir).expect("symlink dir");
    let link_leaf = canonical_ws.join("escape_leaf.txt");
    std::os::unix::fs::symlink(&outside_secret, &link_leaf).expect("symlink leaf");

    // 1. Entry with `..` traversal
    let mut dotdot_entry = base_entry.clone();
    dotdot_entry.id = "dotdot".to_string();
    dotdot_entry.original_path = canonical_ws.join("../outside/secret.txt");

    // 2. Entry traversing symlink dir inside cwd
    let mut symdir_entry = base_entry.clone();
    symdir_entry.id = "symdir".to_string();
    symdir_entry.original_path = link_dir.join("via_symdir.txt");

    // 3. Entry targeting symlink leaf inside cwd
    let mut symleaf_entry = base_entry.clone();
    symleaf_entry.id = "symleaf".to_string();
    symleaf_entry.original_path = link_leaf.clone();

    seed_flight_session(
        &paths,
        "flight-escapes",
        999_991,
        Some(&canonical_ws),
        vec![dotdot_entry, symdir_entry, symleaf_entry],
    );

    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("backend");
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RewindAgentFlightSession {
                session_id: "flight-escapes".to_string(),
                terminate_agent: false,
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("rewind");

    let Some(CoreEvent::AgentFlightRewound(report)) = rx.recv().await else {
        panic!("expected AgentFlightRewound");
    };
    assert_eq!(report.restored_count, 0);
    assert_eq!(report.skipped_count, 3);
    assert_eq!(report.blocked_paths.len(), 3);
    assert_eq!(
        fs::read_to_string(&outside_secret).expect("read outside"),
        "OUTSIDE_UNTOUCHED"
    );
    assert!(!outside_dir.join("via_symdir.txt").exists());

    // 4. Symlinked session `cwd` must fail rewind cleanly
    let symlink_cwd = paths.home.join("ws_symlink");
    std::os::unix::fs::symlink(&outside_dir, &symlink_cwd).expect("symlink cwd");
    seed_flight_session(
        &paths,
        "flight-symcwd",
        999_992,
        Some(&symlink_cwd),
        vec![base_entry],
    );
    let (tx, _rx) = mpsc::channel(8);
    let err = backend
        .execute(
            CoreCommand::RewindAgentFlightSession {
                session_id: "flight-symcwd".to_string(),
                terminate_agent: false,
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("symlink cwd must be rejected");
    assert!(err.to_string().contains("symlink"));
}

#[tokio::test]
async fn flight_rewind_must_reject_original_path_equal_to_cwd_without_writing_to_parent_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_paths(tmp.path());
    let workspace = paths.home.join("project");
    fs::create_dir_all(&workspace).expect("mkdir workspace");
    let canonical_ws = fs::canonicalize(&workspace).expect("canon ws");

    let tracked = canonical_ws.join("seed.txt");
    fs::write(&tracked, b"seed").expect("write seed");

    let flight_vault_root = paths.data_dir.join("flight_vault");
    fs::create_dir_all(&flight_vault_root).expect("mkdir flight_vault");
    let vault_cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![canonical_ws.clone()],
        max_total_bytes: 10 * 1024 * 1024,
        retention_days: 7,
        vault_root: flight_vault_root,
        allow_hardlink_mode: false,
    };
    let protected = vault_protect_file_with_total(&tracked, &canonical_ws, &vault_cfg, 0, &[])
        .expect("protect");
    let mut cwd_self_entry = protected.outcome.entry;
    // Malicious/corrupted checkpoint pointing to `cwd` itself!
    cwd_self_entry.original_path = canonical_ws.clone();

    seed_flight_session(
        &paths,
        "flight-cwd-self",
        999_993,
        Some(&canonical_ws),
        vec![cwd_self_entry],
    );

    let parent_before: Vec<PathBuf> = fs::read_dir(&paths.home)
        .expect("read_dir home")
        .flatten()
        .map(|e| e.path())
        .collect();

    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("backend");
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RewindAgentFlightSession {
                session_id: "flight-cwd-self".to_string(),
                terminate_agent: false,
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("rewind");

    let Some(CoreEvent::AgentFlightRewound(report)) = rx.recv().await else {
        panic!("expected AgentFlightRewound");
    };
    let parent_after: Vec<PathBuf> = fs::read_dir(&paths.home)
        .expect("read_dir home")
        .flatten()
        .map(|e| e.path())
        .collect();

    assert_eq!(
        parent_before, parent_after,
        "rewind must NEVER write files into cwd.parent() outside cwd"
    );
    assert_eq!(
        report.restored_count, 0,
        "original_path == cwd must not be restored"
    );
    assert_eq!(report.skipped_count, 1);
}

#[tokio::test]
async fn flight_rewind_must_reject_vault_path_dotdot_escape_outside_flight_vault() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_paths(tmp.path());
    let workspace = paths.home.join("project");
    fs::create_dir_all(&workspace).expect("mkdir workspace");
    let canonical_ws = fs::canonicalize(&workspace).expect("canon ws");

    let outside_secret = paths.data_dir.join("outside_secret.pem");
    fs::write(&outside_secret, b"SECRET_PRIVATE_KEY_DATA").expect("write secret");

    let flight_vault_root = paths.data_dir.join("flight_vault");
    fs::create_dir_all(&flight_vault_root).expect("mkdir flight_vault");

    // Lexical starts_with(&flight_vault_root) is TRUE for `<data_dir>/flight_vault/../outside_secret.pem`!
    let escaped_vault_path = flight_vault_root.join("..").join("outside_secret.pem");

    let rogue_entry = VaultSnapshotItem {
        id: "vault-dotdot".to_string(),
        original_path: canonical_ws.join("exfiltrated.txt"),
        vault_path: escaped_vault_path,
        size_bytes: 23,
        content_hash: "0".repeat(64),
        created_at: Utc::now(),
        expires_at: Utc::now() + chrono::Duration::days(7),
        watched_root: canonical_ws.clone(),
        used_cow_clone: false,
        used_hardlink: false,
    };

    seed_flight_session(
        &paths,
        "flight-vault-dotdot",
        999_994,
        Some(&canonical_ws),
        vec![rogue_entry],
    );

    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("backend");
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RewindAgentFlightSession {
                session_id: "flight-vault-dotdot".to_string(),
                terminate_agent: false,
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("rewind");

    let Some(CoreEvent::AgentFlightRewound(report)) = rx.recv().await else {
        panic!("expected AgentFlightRewound");
    };
    assert!(
        !canonical_ws.join("exfiltrated.txt").exists(),
        "vault_path with '..' escaping flight_vault must NEVER copy outside file into workspace"
    );
    assert_eq!(report.restored_count, 0);
    assert_eq!(report.skipped_count, 1);
}

#[tokio::test]
async fn flight_rewind_must_reject_non_rewindable_directory_target_inside_cwd() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_paths(tmp.path());
    let workspace = paths.home.join("project");
    let subdir = workspace.join("src_dir");
    fs::create_dir_all(&subdir).expect("mkdir subdir");
    let canonical_ws = fs::canonicalize(&workspace).expect("canon ws");

    let tracked = canonical_ws.join("seed.txt");
    fs::write(&tracked, b"seed").expect("write seed");

    let flight_vault_root = paths.data_dir.join("flight_vault");
    fs::create_dir_all(&flight_vault_root).expect("mkdir flight_vault");
    let vault_cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![canonical_ws.clone()],
        max_total_bytes: 10 * 1024 * 1024,
        retention_days: 7,
        vault_root: flight_vault_root,
        allow_hardlink_mode: false,
    };
    let protected = vault_protect_file_with_total(&tracked, &canonical_ws, &vault_cfg, 0, &[])
        .expect("protect");
    let mut dir_target_entry = protected.outcome.entry;
    dir_target_entry.original_path = canonical_ws.join("src_dir");

    seed_flight_session(
        &paths,
        "flight-dir-target",
        999_995,
        Some(&canonical_ws),
        vec![dir_target_entry],
    );

    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("backend");
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RewindAgentFlightSession {
                session_id: "flight-dir-target".to_string(),
                terminate_agent: false,
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("rewind");

    let Some(CoreEvent::AgentFlightRewound(report)) = rx.recv().await else {
        panic!("expected AgentFlightRewound");
    };
    assert_eq!(
        report.restored_count, 0,
        "directory target inside cwd is non-rewindable and must be skipped"
    );
    assert_eq!(report.skipped_count, 1);
    assert!(
        !canonical_ws.join("src_dir (restored 1)").exists(),
        "must not materialize renamed file alongside existing directory"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn flight_rewind_terminate_agent_kills_live_child_and_protects_critical_or_reused_pids() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_paths(tmp.path());
    let workspace = paths.home.join("project");
    fs::create_dir_all(&workspace).expect("mkdir workspace");
    let canonical_ws = fs::canonicalize(&workspace).expect("canon ws");

    // 1. Live non-critical child process gets terminated cleanly on terminate_agent=true
    let mut child = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let child_pid = child.id();

    seed_flight_session(
        &paths,
        "flight-term-live",
        child_pid,
        Some(&canonical_ws),
        Vec::new(),
    );

    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("backend");
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RewindAgentFlightSession {
                session_id: "flight-term-live".to_string(),
                terminate_agent: true,
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("rewind live child");
    let Some(CoreEvent::AgentFlightRewound(report)) = rx.recv().await else {
        panic!("expected AgentFlightRewound");
    };
    assert!(report.terminated_agent);
    drop(child.wait());

    // 2. PID reused by a critical session process (e.g. Hyprland) MUST NOT be signaled!
    let mock_proc = Arc::new(MockProcessBackend::new(
        vec![ProcessInfo {
            pid: 4242,
            ppid: Some(1),
            pgid: Some(4242),
            name: "Hyprland".to_string(),
            cmd: vec!["Hyprland".to_string()],
            exe: Some(PathBuf::from("/usr/bin/Hyprland")),
            cwd: Some(PathBuf::from("/home/user")),
            status: ProcessStatus::Running,
            cpu_percent: 1.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 1_700_999_999,
            run_time_secs: 500,
            listening_ports: Vec::new(),
        }],
        999_001,
    ));

    seed_flight_session(
        &paths,
        "flight-claude-4242-1700000000",
        4242,
        Some(&canonical_ws),
        Vec::new(),
    );

    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let guarded_backend = RealCoreBackend::with_context(
        broomie_platform::PlatformProfile::detect(),
        paths.clone(),
        broomie_core::BroomieConfig::default(),
        Some(db),
    )
    .expect("construct backend")
    .with_process_backends(mock_proc.clone(), mock_proc.clone());

    let (tx, mut rx) = mpsc::channel(8);
    guarded_backend
        .execute(
            CoreCommand::RewindAgentFlightSession {
                session_id: "flight-claude-4242-1700000000".to_string(),
                terminate_agent: true,
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("rewind with critical reused PID");
    let Some(CoreEvent::AgentFlightRewound(crit_report)) = rx.recv().await else {
        panic!("expected AgentFlightRewound");
    };
    assert!(
        !crit_report.terminated_agent && mock_proc.recorded_signals().is_empty(),
        "critical session / PID-reused process must NEVER be terminated on flight rewind"
    );
}
