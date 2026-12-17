use std::path::{Path, PathBuf};

use broomie_analyzer::{AppRemnant, LargeFileEntry, RemnantKind};
#[cfg(unix)]
use broomie_core::cleaners::system::MacosSystemCleaner;
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel,
};
#[cfg(unix)]
use broomie_core::cleaners::{CleanerModule, ScanContext};
use broomie_core::platform::{
    ElevationPlan, ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile,
    PrivilegeLevel, ProcessInfo, ProcessStatus, RecordedSignal, SignalKind, StandardPaths,
    extract_macos_app_bundle_name,
};
use broomie_core::recovery::PreMutationSnapshotProvider;
use broomie_core::storage::StorageDb;
use broomie_core::{
    BlockingProcessKind, BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent,
    DeletionMode, QuitProcessTarget, RealCoreBackend, SafetyError, SafetyGuard,
    clean_item_from_duplicate_path, clean_item_from_hygiene_path, clean_item_from_large_file,
    clean_item_from_remnant, inspect_active_clean_blockers, quit_blocking_processes,
};
use chrono::Utc;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn fake_user_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    }
}

fn make_file_item(id: &str, path: PathBuf, allowed_root: Option<PathBuf>, size: u64) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: "test.cleaner".to_string(),
        label: format!("Test {id}"),
        path,
        allowed_root,
        size_bytes: size,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }
}

#[test]
fn protected_paths_block_os_home_credentials_git_and_env() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home-user");
    std::fs::create_dir_all(home.join(".ssh")).expect("mkdir .ssh");
    std::fs::create_dir_all(home.join(".cache/app")).expect("mkdir cache");
    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    for p in [
        "/",
        "/tmp",
        "/var",
        "/var/tmp",
        "/private/tmp",
        "/private/var",
        "/private/var/tmp",
        "/bin",
        "/bin/sh",
        "/sbin",
        "/usr",
        "/usr/local/bin",
        "/etc",
        "/etc/passwd",
        "/lib",
        "/lib64",
        "/boot",
        "/dev",
        "/proc",
        "/sys",
        "/System",
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Program Files",
        r"C:\Program Files (x86)\App",
    ] {
        assert!(
            guard.is_protected_path(Path::new(p)),
            "expected {p} to be protected"
        );
    }

    assert!(guard.is_protected_path(&home));
    assert!(guard.is_protected_path(&home.join(".ssh")));
    assert!(guard.is_protected_path(&home.join(".ssh/id_ed25519")));
    assert!(guard.is_protected_path(&home.join(".gnupg")));
    assert!(guard.is_protected_path(&home.join(".aws/credentials")));
    assert!(guard.is_protected_path(&home.join("repo/.git")));
    assert!(guard.is_protected_path(&home.join("repo/.git/config")));
    assert!(guard.is_protected_path(&home.join("repo/.env")));
    assert!(guard.is_protected_path(&home.join("repo/.env.local")));
    assert!(guard.is_protected_path(&home.join(".cache/app/../../.ssh/id_rsa")));

    assert!(!guard.is_protected_path(&home.join(".cache/app")));
    assert!(!guard.is_protected_path(&home.join("repo/target")));
}

#[cfg(unix)]
#[test]
fn symlink_escape_rejected_on_direct_and_nested_targets() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_root = home.join(".cache");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&cache_root).expect("mkdir cache");
    std::fs::create_dir_all(&outside_dir).expect("mkdir outside");

    let secret_file = outside_dir.join("secret.txt");
    std::fs::write(&secret_file, b"keep-me").expect("write secret");

    // 1. Direct symlink pointing outside allowed_root
    let escaping_link = cache_root.join("escape-link");
    symlink(&secret_file, &escaping_link).expect("create symlink");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let err = guard
        .validate_path(&escaping_link, Some(&cache_root))
        .expect_err("direct symlink escape must fail");
    assert!(matches!(err, SafetyError::SymlinkEscape { .. }));

    // execute_clean must return BroomieError::SafetyViolation and leave outside file untouched
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory().expect("db");
    let item = make_file_item(
        "escape",
        escaping_link.clone(),
        Some(cache_root.clone()),
        10,
    );
    let res = guard.execute_clean(
        &[item],
        DeletionMode::Permanent,
        false,
        &inspector,
        Some(&db),
        &CancellationToken::new(),
    );
    assert!(matches!(res, Err(BroomieError::SafetyViolation(_))));
    assert!(secret_file.exists());

    // 2. Traversing through a symlinked parent directory inside allowed_root to target outside
    //    must still be rejected across all modes (DryRun, Trash, Permanent, Shred).
    let parent_link = cache_root.join("parent-escape-link");
    symlink(&outside_dir, &parent_link).expect("create symlinked parent");
    let traversed_target = parent_link.join("secret.txt");
    for mode in [
        DeletionMode::DryRun,
        DeletionMode::Trash,
        DeletionMode::Permanent,
        DeletionMode::Shred,
    ] {
        let traversed_item = make_file_item(
            &format!("traversed-{mode:?}"),
            traversed_target.clone(),
            Some(cache_root.clone()),
            20,
        );
        let nested_res = guard.execute_clean(
            &[traversed_item],
            mode,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        );
        assert!(
            matches!(
                nested_res,
                Err(BroomieError::SafetyViolation(
                    SafetyError::SymlinkEscape { .. }
                ))
            ),
            "traversal through symlink parent must trigger SymlinkEscape in {mode:?}, got {nested_res:?}"
        );
        assert!(secret_file.exists());
        assert_eq!(
            std::fs::read(&secret_file).expect("read secret"),
            b"keep-me"
        );
    }

    // Trailing-slash or trailing-dot directory symlink targeting outside must also be rejected.
    let dir_link = cache_root.join("dir-escape-link");
    symlink(&outside_dir, &dir_link).expect("create dir symlink");
    for suffix in ["", "/", "/."] {
        let probe = PathBuf::from(format!("{}{}", dir_link.display(), suffix));
        let err = guard
            .validate_path(&probe, Some(&cache_root))
            .expect_err("directory symlink escape must fail regardless of trailing slash/dot");
        assert!(matches!(err, SafetyError::SymlinkEscape { .. }));
    }

    // 3. Symlink pointing into protected path (e.g. ~/.ssh)
    std::fs::create_dir_all(paths.home.join(".ssh")).expect("mkdir ssh");
    let ssh_link = cache_root.join("ssh-alias");
    symlink(paths.home.join(".ssh"), &ssh_link).expect("ssh symlink");
    let prot_err = guard
        .validate_path(&ssh_link, None)
        .expect_err("symlink to ~/.ssh must fail");
    assert!(matches!(prot_err, SafetyError::ProtectedPath { .. }));

    // 4. Symlinked home directory (mirrors macOS /var -> /private/var) still protects
    //    credential directories created after SafetyGuard::new.
    let real_home = tmp.path().join("real_home");
    std::fs::create_dir_all(real_home.join(".cache")).expect("mkdir real_home cache");
    let alias_home = tmp.path().join("alias_home");
    symlink(&real_home, &alias_home).expect("symlink alias_home");
    let alias_paths = StandardPaths::for_home(alias_home.clone());
    let alias_guard = SafetyGuard::new(&alias_paths, PrivilegeLevel::User);
    std::fs::create_dir_all(real_home.join(".ssh")).expect("mkdir real_home .ssh later");
    let alias_ssh_link = alias_home.join(".cache/ssh-alias");
    symlink(alias_home.join(".ssh"), &alias_ssh_link).expect("symlink alias ssh");
    let alias_err = alias_guard
        .validate_path(&alias_ssh_link, None)
        .expect_err("symlinked home must protect ~/.ssh created after SafetyGuard::new");
    assert!(matches!(alias_err, SafetyError::ProtectedPath { .. }));
}

#[test]
fn dry_run_does_not_mutate_and_logs_audit() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/app");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let target = cache_dir.join("blob.bin");
    std::fs::write(&target, vec![42_u8; 256]).expect("write");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("db");
    let inspector = MockProcessBackend::default();

    let item = make_file_item("dry", target.clone(), Some(cache_dir), 256);
    let summary = guard
        .execute_clean(
            &[item],
            DeletionMode::DryRun,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("dry run succeeds");

    assert!(target.exists(), "DryRun must never delete target");
    assert_eq!(summary.mode, DeletionMode::DryRun);
    assert_eq!(summary.succeeded_count, 1);
    assert_eq!(summary.freed_bytes, 256);
    assert_eq!(summary.outcomes[0].outcome, "DryRun");

    let logs = db.list_audit_logs(10).expect("logs");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].outcome, "DryRun");
    assert_eq!(logs[0].deletion_mode, "DryRun");
}

#[test]
fn active_process_guard_blocks_unless_allowed() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/browser");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let target = cache_dir.join("cache.dat");
    std::fs::write(&target, b"browser-data").expect("write");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("db");

    let inspector = MockProcessBackend::new(
        vec![ProcessInfo {
            pid: 4242,
            ppid: Some(1),
            pgid: Some(4242),
            name: "firefox".to_string(),
            cmd: vec!["firefox".to_string()],
            exe: None,
            cwd: None,
            status: ProcessStatus::Running,
            cpu_percent: 5.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 100,
            run_time_secs: 60,
            listening_ports: Vec::new(),
        }],
        9999,
    );

    let mut item = make_file_item("active", target.clone(), Some(cache_dir), 12);
    item.active_pids = vec![4242];
    item.activity = Some(ProjectActivityStatus::Active { pids: vec![4242] });

    assert!(matches!(
        guard.check_active_process(&item, &inspector, false),
        Err(SafetyError::ActiveProcess { .. })
    ));
    assert!(guard.check_active_process(&item, &inspector, true).is_ok());

    // execute_clean with allow_active=false skips cleanly and preserves target
    let skipped_summary = guard
        .execute_clean(
            std::slice::from_ref(&item),
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("execute_clean skips active item");
    assert_eq!(skipped_summary.skipped_count, 1);
    assert_eq!(skipped_summary.succeeded_count, 0);
    assert_eq!(skipped_summary.outcomes[0].outcome, "Skipped");
    assert!(target.exists());

    // With allow_active=true it cleans the file
    let cleaned_summary = guard
        .execute_clean(
            &[item],
            DeletionMode::Permanent,
            true,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("execute_clean with allow_active=true");
    assert_eq!(cleaned_summary.succeeded_count, 1);
    assert!(!target.exists());
}

#[test]
fn elevation_required_item_is_skipped_and_batch_continues() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let user_file = cache_dir.join("user-temp.bin");
    std::fs::write(&user_file, b"temp-123").expect("write");

    let paths = StandardPaths::for_home(home);
    let profile = fake_user_profile();
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("db");
    let inspector = MockProcessBackend::default();

    let plan = ElevationPlan::for_command(
        &profile,
        "journalctl",
        &["--vacuum-time=7d"],
        "Vacuum journal",
    );
    let elevated_item = CleanItem {
        id: "system.linux:journalctl".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "Journal".to_string(),
        path: PathBuf::from("/var/log/journal"),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 2,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "journalctl".to_string(),
            args: vec!["--vacuum-time=7d".to_string()],
        },
        selected_by_default: false,
        requires_elevation: plan,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let user_item = make_file_item("user.temp", user_file.clone(), Some(cache_dir), 8);

    let summary = guard
        .execute_clean(
            &[elevated_item, user_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("batch continues after skipping elevated item");

    assert_eq!(summary.skipped_count, 1);
    assert_eq!(summary.succeeded_count, 1);
    assert_eq!(summary.outcomes[0].outcome, "Skipped");
    assert_eq!(
        summary.outcomes[0].error.as_deref(),
        Some("Requires elevation")
    );
    assert_eq!(summary.outcomes[1].outcome, "Deleted");
    assert!(!user_file.exists());

    let logs = db.list_audit_logs(10).expect("logs");
    assert_eq!(logs.len(), 2);
    assert!(
        logs.iter()
            .any(|l| l.outcome == "Skipped" && l.error_msg.as_deref() == Some("Requires elevation"))
    );
    assert!(logs.iter().any(|l| l.outcome == "Deleted"));
}

#[test]
fn trash_permanent_and_shred_modes_work_and_record_audit() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/work");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");

    let perm_dir = cache_dir.join("perm-dir");
    std::fs::create_dir_all(&perm_dir).expect("mkdir perm");
    std::fs::write(perm_dir.join("a.txt"), b"permanent").expect("write");

    let shred_file = cache_dir.join("shred.txt");
    std::fs::write(&shred_file, vec![0x5A_u8; 4096]).expect("write");

    let trash_file = cache_dir.join("trash.txt");
    std::fs::write(&trash_file, b"move-to-trash").expect("write");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("db");
    let inspector = MockProcessBackend::default();

    let perm_sum = guard
        .execute_clean(
            &[make_file_item(
                "perm",
                perm_dir.clone(),
                Some(cache_dir.clone()),
                9,
            )],
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("permanent delete");
    assert_eq!(perm_sum.succeeded_count, 1);
    assert!(!perm_dir.exists());

    let shred_sum = guard
        .execute_clean(
            &[make_file_item(
                "shred",
                shred_file.clone(),
                Some(cache_dir.clone()),
                4096,
            )],
            DeletionMode::Shred,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("shred delete");
    assert_eq!(shred_sum.succeeded_count, 1);
    assert!(!shred_file.exists());

    // Trash deletion (cleanup from Trash afterward if possible so user trash stays tidy)
    let trash_sum = guard
        .execute_clean(
            &[make_file_item(
                "trash",
                trash_file.clone(),
                Some(cache_dir),
                13,
            )],
            DeletionMode::Trash,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("trash execute_clean");

    if trash_sum.succeeded_count == 1 {
        assert!(!trash_file.exists());
        assert_eq!(trash_sum.outcomes[0].outcome, "Trashed");
        let logs = db.list_audit_logs(10).expect("logs");
        assert!(logs.iter().any(|l| l.outcome == "Trashed"));
    } else {
        // In minimal containers without any trash backend support, outcome is Failed + audited
        assert_eq!(trash_sum.outcomes[0].outcome, "Failed");
    }
}

fn build_sample_cookies_sqlite() -> Vec<u8> {
    let mut buf = vec![0u8; 8192];
    let header_0: [u8; 24] = [
        83, 81, 76, 105, 116, 101, 32, 102, 111, 114, 109, 97, 116, 32, 51, 0, 16, 0, 1, 1, 0, 64,
        32, 32,
    ];
    buf[0..24].copy_from_slice(&header_0);
    buf[27] = 2;
    buf[31] = 2;
    buf[43] = 1;
    buf[47] = 4;
    buf[59] = 1;
    buf[95..101].copy_from_slice(&[2, 0, 46, 153, 176, 13]);
    buf[104..110].copy_from_slice(&[1, 15, 136, 0, 15, 136]);
    let schema_rec: [u8; 121] = [
        118, 1, 7, 23, 35, 35, 1, 129, 51, 116, 97, 98, 108, 101, 109, 111, 122, 95, 99, 111, 111,
        107, 105, 101, 115, 109, 111, 122, 95, 99, 111, 111, 107, 105, 101, 115, 2, 67, 82, 69, 65,
        84, 69, 32, 84, 65, 66, 76, 69, 32, 109, 111, 122, 95, 99, 111, 111, 107, 105, 101, 115,
        32, 40, 105, 100, 32, 73, 78, 84, 69, 71, 69, 82, 32, 80, 82, 73, 77, 65, 82, 89, 32, 75,
        69, 89, 44, 32, 104, 111, 115, 116, 32, 84, 69, 88, 84, 44, 32, 110, 97, 109, 101, 32, 84,
        69, 88, 84, 44, 32, 118, 97, 108, 117, 101, 32, 84, 69, 88, 84, 41, 13,
    ];
    buf[3976..4097].copy_from_slice(&schema_rec);
    buf[4100..4110].copy_from_slice(&[3, 15, 122, 0, 15, 213, 15, 171, 15, 122]);
    let rows_rec: [u8; 134] = [
        47, 3, 5, 0, 53, 19, 51, 116, 114, 97, 99, 107, 101, 114, 46, 101, 118, 105, 108, 46, 101,
        120, 97, 109, 112, 108, 101, 117, 105, 100, 100, 114, 111, 112, 95, 116, 114, 97, 99, 107,
        101, 114, 95, 99, 111, 111, 107, 105, 101, 40, 2, 5, 0, 43, 21, 45, 103, 105, 115, 116, 46,
        103, 105, 116, 104, 117, 98, 46, 99, 111, 109, 112, 114, 101, 102, 107, 101, 101, 112, 95,
        103, 105, 115, 116, 95, 99, 111, 111, 107, 105, 101, 41, 1, 5, 0, 35, 27, 49, 46, 103, 105,
        116, 104, 117, 98, 46, 99, 111, 109, 115, 101, 115, 115, 105, 111, 110, 107, 101, 101, 112,
        95, 103, 105, 116, 104, 117, 98, 95, 99, 111, 111, 107, 105, 101,
    ];
    buf[8058..8192].copy_from_slice(&rows_rec);
    buf
}

#[test]
fn sqlite_domain_prune_preserves_whitelisted_rows() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let profile_dir = home.join(".mozilla/firefox/default");
    std::fs::create_dir_all(&profile_dir).expect("mkdir");
    let db_file = profile_dir.join("cookies.sqlite");
    std::fs::write(&db_file, build_sample_cookies_sqlite()).expect("write sqlite fixture");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let audit_db = StorageDb::open_in_memory().expect("audit db");
    let inspector = MockProcessBackend::default();

    let item = CleanItem {
        id: "privacy.browser:cookies".to_string(),
        cleaner_id: "privacy.browser".to_string(),
        label: "Firefox Cookies".to_string(),
        path: db_file.clone(),
        allowed_root: Some(profile_dir),
        size_bytes: std::fs::metadata(&db_file).expect("meta").len(),
        file_count: 1,
        category: CleanerCategory::Privacy,
        risk: RiskLevel::Caution,
        method: CleanMethod::SqliteDomainPrune {
            tables: vec!["moz_cookies".to_string()],
            whitelist_domains: vec!["github.com".to_string()],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let summary = guard
        .execute_clean(
            &[item],
            DeletionMode::Trash,
            false,
            &inspector,
            Some(&audit_db),
            &CancellationToken::new(),
        )
        .expect("prune succeeds");
    assert_eq!(summary.succeeded_count, 1);
    assert!(db_file.exists(), "DB file itself must not be deleted");

    // `execute_sqlite_domain_prune` runs VACUUM after DELETE, removing pruned text pages.
    let bytes = std::fs::read(&db_file).expect("read pruned db");
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("keep_github_cookie"));
    assert!(text.contains("keep_gist_cookie"));
    assert!(!text.contains("tracker.evil.example"));
    assert!(!text.contains("drop_tracker_cookie"));

    let logs = audit_db.list_audit_logs(10).expect("logs");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].outcome, "Deleted");
}

#[test]
fn sqlite_vacuum_and_cancellation_work() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let db_dir = home.join(".config/app");
    std::fs::create_dir_all(&db_dir).expect("mkdir");
    let db_path = db_dir.join("state.sqlite");
    {
        let db = StorageDb::open(&db_path).expect("open sqlite");
        db.record_audit(&broomie_core::storage::AuditRecord {
            id: None,
            session_id: "seed".to_string(),
            timestamp: Utc::now(),
            cleaner_id: "seed".to_string(),
            path: "/tmp/seed".to_string(),
            size_bytes: 100,
            deletion_mode: "DryRun".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "DryRun".to_string(),
            error_msg: None,
        })
        .expect("seed audit");
    }

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let audit_db = StorageDb::open_in_memory().expect("audit db");
    let inspector = MockProcessBackend::default();

    let item = CleanItem {
        id: "privacy.sqlite_vacuum:state".to_string(),
        cleaner_id: "privacy.sqlite_vacuum".to_string(),
        label: "Vacuum DB".to_string(),
        path: db_path.clone(),
        allowed_root: Some(db_dir),
        size_bytes: std::fs::metadata(&db_path).expect("meta").len(),
        file_count: 1,
        category: CleanerCategory::Privacy,
        risk: RiskLevel::Safe,
        method: CleanMethod::SqliteVacuum,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    // Cancelled token aborts before mutating
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let cancel_res = guard.execute_clean(
        std::slice::from_ref(&item),
        DeletionMode::Trash,
        false,
        &inspector,
        Some(&audit_db),
        &cancelled,
    );
    assert!(matches!(cancel_res, Err(BroomieError::Cancelled)));

    // Active run vacuums in place and logs audit
    let sum = guard
        .execute_clean(
            &[item],
            DeletionMode::Trash,
            false,
            &inspector,
            Some(&audit_db),
            &CancellationToken::new(),
        )
        .expect("vacuum succeeds");
    assert_eq!(sum.succeeded_count, 1);
    assert!(db_path.is_file());
}

#[test]
fn helper_converters_populate_allowed_root_and_fields() {
    let remnant = AppRemnant {
        app_name: "legacy".to_string(),
        path: PathBuf::from("/tmp/u/.config/legacy"),
        size_bytes: 100,
        kind: RemnantKind::Config,
    };
    let rem_item = clean_item_from_remnant(&remnant);
    assert_eq!(rem_item.category, CleanerCategory::Remnant);
    assert_eq!(rem_item.allowed_root, Some(PathBuf::from("/tmp/u/.config")));

    let dup_item =
        clean_item_from_duplicate_path(Path::new("/tmp/u/dup.bin"), 512, "abcdef1234567890");
    assert_eq!(dup_item.category, CleanerCategory::Duplicate);
    assert_eq!(dup_item.allowed_root, Some(PathBuf::from("/tmp/u")));

    let empty_item = clean_item_from_hygiene_path(Path::new("/tmp/u/empty"), false);
    assert_eq!(empty_item.allowed_root, Some(PathBuf::from("/tmp/u")));

    let broken_item = clean_item_from_hygiene_path(Path::new("/tmp/u/dangling"), true);
    assert_eq!(broken_item.allowed_root, None);

    let large_item = clean_item_from_large_file(&LargeFileEntry {
        path: PathBuf::from("/tmp/u/big.iso"),
        size_bytes: 2048,
        allocated_bytes: 2048,
        is_cloud_placeholder: false,
        cloud_provider: None,
        age_days: 90,
        modified_at: Utc::now(),
    });
    assert_eq!(large_item.category, CleanerCategory::Disk);
    assert_eq!(large_item.risk, RiskLevel::Caution);
    assert_eq!(large_item.allowed_root, Some(PathBuf::from("/tmp/u")));
    assert_eq!(large_item.size_bytes, 2048);

    let cloud_large_item = clean_item_from_large_file(&LargeFileEntry {
        path: PathBuf::from("/tmp/u/OneDrive/huge.zip"),
        size_bytes: 50_000_000,
        allocated_bytes: 0,
        is_cloud_placeholder: true,
        cloud_provider: Some("OneDrive".to_string()),
        age_days: 10,
        modified_at: Utc::now(),
    });
    assert_eq!(cloud_large_item.size_bytes, 0);
}

#[test]
fn validate_path_normalizes_trailing_slashes_on_root_and_target() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let scratch_dir = tmp.path().join("work").join("scratch");
    let gocache_dir = scratch_dir.join("gocache");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&home).expect("mkdir home");
    std::fs::create_dir_all(&gocache_dir).expect("mkdir gocache");
    std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
    std::fs::write(gocache_dir.join("README"), b"go cache").expect("write marker");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    let root_with_slash = PathBuf::from(format!("{}/", scratch_dir.display()));
    let target_with_slash = PathBuf::from(format!("{}/", gocache_dir.display()));
    let outside_with_slash = PathBuf::from(format!("{}/", outside_dir.display()));

    // Trailing slashes on both allowed_root and target must validate cleanly.
    guard
        .validate_path(&target_with_slash, Some(&root_with_slash))
        .expect("trailing slash target inside trailing slash allowed_root should succeed");
    guard
        .validate_path(&gocache_dir, Some(&root_with_slash))
        .expect("target without trailing slash inside trailing slash allowed_root should succeed");
    guard
        .validate_path(&target_with_slash, Some(&scratch_dir))
        .expect("trailing slash target inside normalized allowed_root should succeed");

    // Outside directory with trailing slash must still be rejected.
    let err = guard
        .validate_path(&outside_with_slash, Some(&root_with_slash))
        .expect_err("outside target with trailing slash must be rejected");
    assert!(matches!(err, SafetyError::SymlinkEscape { .. }));

    // Permanent removal of a trailing-slash directory inside trailing-slash root succeeds cleanly.
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory().expect("db");
    let item = make_file_item(
        "trailing-slash-gocache",
        target_with_slash,
        Some(root_with_slash),
        8,
    );
    let summary = guard
        .execute_clean(
            &[item],
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("clean trailing-slash target");
    assert_eq!(summary.succeeded_count, 1);
    assert!(!gocache_dir.exists());
}

struct FailingProcessInspector;

impl broomie_core::platform::ProcessInspector for FailingProcessInspector {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, broomie_core::platform::PlatformError> {
        Err(broomie_core::platform::PlatformError::System(
            "simulated procfs failure".to_string(),
        ))
    }

    fn is_process_alive(&self, _pid: u32) -> bool {
        false
    }

    fn current_pid(&self) -> u32 {
        9999
    }

    fn protected_ancestor_pids(&self) -> Vec<u32> {
        vec![0, 1, 9999]
    }
}

#[test]
fn tri_state_process_probe_fails_closed_for_guarded_items() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/firefox");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let target = cache_dir.join("cache.bin");
    std::fs::write(&target, b"keep-me").expect("write");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let failing = FailingProcessInspector;
    let db = StorageDb::open_in_memory().expect("db");

    let mut guarded_item = make_file_item("browser-guarded", target.clone(), Some(cache_dir), 7);
    guarded_item.category = CleanerCategory::Browser;

    let err = guard
        .check_active_process(&guarded_item, &failing, false)
        .expect_err("inconclusive process probe must fail closed");
    assert!(matches!(err, SafetyError::ProcessProbeInconclusive { .. }));

    let sum = guard
        .execute_clean(
            &[guarded_item.clone()],
            DeletionMode::Permanent,
            false,
            &failing,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("execute_clean skips fail-closed");
    assert_eq!(sum.skipped_count, 1);
    assert_eq!(sum.succeeded_count, 0);
    assert_eq!(
        sum.outcomes[0].error.as_deref(),
        Some("Process probe inconclusive (fail-closed)")
    );
    assert!(target.exists(), "guarded target must not be deleted");

    // Explicit allow_active overrides the inconclusive process check.
    let override_sum = guard
        .execute_clean(
            &[guarded_item],
            DeletionMode::Permanent,
            true,
            &failing,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("allow_active overrides inconclusive probe");
    assert_eq!(override_sum.succeeded_count, 1);
    assert!(!target.exists());
}

#[test]
fn sqlite_wal_shm_guard_skips_recently_active_wal_and_allows_override() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let profile_dir = home.join(".mozilla/firefox/default");
    std::fs::create_dir_all(&profile_dir).expect("mkdir");
    let db_path = profile_dir.join("places.sqlite");

    {
        let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
        conn.execute_batch(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, body TEXT);
             INSERT INTO t (body) VALUES ('hello');",
        )
        .expect("seed sqlite");
    }

    let wal_path = profile_dir.join("places.sqlite-wal");
    let shm_path = profile_dir.join("places.sqlite-shm");
    std::fs::write(&wal_path, b"non-empty-active-wal-frame").expect("write active wal");
    std::fs::write(&shm_path, b"shm-index").expect("write active shm");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let audit_db = StorageDb::open_in_memory().expect("audit db");

    let mut vacuum_item = make_file_item(
        "sqlite-wal-test",
        db_path.clone(),
        Some(profile_dir.clone()),
        4096,
    );
    vacuum_item.category = CleanerCategory::Privacy;
    vacuum_item.method = CleanMethod::SqliteVacuum;

    assert!(matches!(
        guard.check_sqlite_wal_in_use(&db_path, false),
        Err(SafetyError::SqliteWalActive { .. })
    ));

    let skipped_sum = guard
        .execute_clean(
            &[vacuum_item.clone()],
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&audit_db),
            &CancellationToken::new(),
        )
        .expect("execute_clean skips active WAL");
    assert_eq!(skipped_sum.skipped_count, 1);
    assert_eq!(skipped_sum.succeeded_count, 0);
    assert!(
        skipped_sum.outcomes[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("Active SQLite WAL in-use"))
    );

    // Zero-byte WAL is not active in-use.
    std::fs::write(&wal_path, b"").expect("truncate wal");
    guard
        .check_sqlite_wal_in_use(&db_path, false)
        .expect("zero-byte WAL is idle");

    // Non-zero fresh WAL can be overridden explicitly via allow_active = true.
    std::fs::write(&wal_path, b"non-empty-wal").expect("rewrite wal");
    let mut prune_item =
        make_file_item("sqlite-prune-wal", db_path.clone(), Some(profile_dir), 4096);
    prune_item.category = CleanerCategory::Privacy;
    prune_item.method = CleanMethod::SqliteDomainPrune {
        tables: vec!["t".to_string()],
        whitelist_domains: Vec::new(),
    };
    let prune_skipped = guard
        .execute_clean(
            &[prune_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&audit_db),
            &CancellationToken::new(),
        )
        .expect("prune skips active WAL");
    assert_eq!(prune_skipped.skipped_count, 1);

    // Clean up fake sidecars before running real VACUUM with allow_active = true.
    std::fs::remove_file(&wal_path).expect("rm fake wal");
    std::fs::remove_file(&shm_path).expect("rm fake shm");
    let vac_ok = guard
        .execute_clean(
            &[vacuum_item],
            DeletionMode::Permanent,
            true,
            &inspector,
            Some(&audit_db),
            &CancellationToken::new(),
        )
        .expect("vacuum succeeds when WAL cleared");
    assert_eq!(vac_ok.succeeded_count, 1);
}

#[test]
fn execute_clean_snapshots_light_processes_once_and_batches_audits() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingInspector {
        full_calls: AtomicUsize,
        light_calls: AtomicUsize,
        processes: Vec<ProcessInfo>,
    }

    impl broomie_core::platform::ProcessInspector for CountingInspector {
        fn list_processes(
            &self,
        ) -> Result<Vec<ProcessInfo>, broomie_core::platform::PlatformError> {
            self.full_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.processes.clone())
        }

        fn list_processes_light(
            &self,
        ) -> Result<Vec<ProcessInfo>, broomie_core::platform::PlatformError> {
            self.light_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.processes.clone())
        }

        fn is_process_alive(&self, pid: u32) -> bool {
            self.processes.iter().any(|p| p.pid == pid)
        }

        fn current_pid(&self) -> u32 {
            9999
        }

        fn protected_ancestor_pids(&self) -> Vec<u32> {
            vec![0, 1, 9999]
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let sys_cache = home.join(".cache/system_batch");
    let browser_cache = home.join(".cache/firefox_batch");
    std::fs::create_dir_all(&sys_cache).expect("mkdir sys");
    std::fs::create_dir_all(&browser_cache).expect("mkdir browser");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("db");
    let inspector = CountingInspector {
        full_calls: AtomicUsize::new(0),
        light_calls: AtomicUsize::new(0),
        processes: Vec::new(),
    };

    // 1. Unguarded batch (System items, empty active_pids, activity=None) -> 0 process scans.
    let mut unguarded_items = Vec::new();
    for idx in 0..5 {
        let p = sys_cache.join(format!("item-{idx}.tmp"));
        std::fs::write(&p, b"abc").expect("write");
        unguarded_items.push(make_file_item(
            &format!("sys-{idx}"),
            p,
            Some(sys_cache.clone()),
            3,
        ));
    }
    let sum1 = guard
        .execute_clean(
            &unguarded_items,
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("unguarded batch clean");
    assert_eq!(sum1.succeeded_count, 5);
    assert_eq!(inspector.full_calls.load(Ordering::SeqCst), 0);
    assert_eq!(inspector.light_calls.load(Ordering::SeqCst), 0);

    // 2. Guarded batch of 5 items -> exactly 1 light process scan, 0 full scans.
    let mut guarded_items = Vec::new();
    for idx in 0..5 {
        let p = browser_cache.join(format!("cache-{idx}.bin"));
        std::fs::write(&p, b"xyz").expect("write");
        let mut item = make_file_item(&format!("browser-{idx}"), p, Some(browser_cache.clone()), 3);
        item.category = CleanerCategory::Browser;
        guarded_items.push(item);
    }
    let sum2 = guard
        .execute_clean(
            &guarded_items,
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("guarded batch clean");
    assert_eq!(sum2.succeeded_count, 5);
    assert_eq!(inspector.full_calls.load(Ordering::SeqCst), 0);
    assert_eq!(inspector.light_calls.load(Ordering::SeqCst), 1);

    // 3. Verify all 10 audit rows were batched cleanly with their batch session IDs.
    let audits = db.list_audit_logs(20).expect("list audits");
    assert_eq!(audits.len(), 10);
    let session1_count = audits
        .iter()
        .filter(|a| a.session_id == sum1.session_id)
        .count();
    let session2_count = audits
        .iter()
        .filter(|a| a.session_id == sum2.session_id)
        .count();
    assert_eq!(session1_count, 5);
    assert_eq!(session2_count, 5);
}

#[cfg(unix)]
#[test]
fn directory_cleanup_allows_sparkle_style_nested_symlinks_without_touching_targets() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let caches_root = home.join("Library/Caches");
    let applications_dir = tmp.path().join("Applications");
    let app_plist = applications_dir.join("Brave Browser.app/Contents/Info.plist");
    std::fs::create_dir_all(app_plist.parent().expect("plist parent")).expect("mkdir app");
    std::fs::write(&app_plist, b"<plist>keep-applications-intact</plist>").expect("write plist");

    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
    let outside_file = outside_dir.join("keep.dat");
    std::fs::write(&outside_file, b"OUTSIDE-DATA-MUST-SURVIVE").expect("write outside");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory().expect("db");

    let seed_sparkle_cache_dir = |dir_name: &str| -> PathBuf {
        let cache_dir = caches_root.join(dir_name);
        let dmg_dir = cache_dir
            .join("org.sparkle-project.Sparkle/PersistentDownloads/BJfVLdLVK/Brave Browser 200.62");
        std::fs::create_dir_all(&dmg_dir).expect("mkdir dmg_dir");
        std::fs::write(dmg_dir.join("payload.bin"), b"sparkle-payload").expect("write payload");

        // Sparkle DMGs commonly contain a symlink named `" "` (trailing space in path) or
        // `"Applications "` pointing to `/Applications`.
        symlink(&applications_dir, dmg_dir.join(" ")).expect("symlink space -> /Applications");
        symlink(&applications_dir, dmg_dir.join("Applications "))
            .expect("symlink trailing-space -> /Applications");
        symlink(&outside_file, dmg_dir.join("outside-file-link")).expect("symlink -> outside_file");
        symlink(
            tmp.path().join("nonexistent/outside/missing_abs"),
            dmg_dir.join("broken-abs "),
        )
        .expect("broken abs symlink");
        symlink(
            "../../../../../../../outside/missing_rel",
            dmg_dir.join("broken-rel"),
        )
        .expect("broken rel symlink");

        // Self-contained symlink cycle inside cache directory should also be unlinked cleanly.
        let cyc_a = dmg_dir.join("cyc_a");
        let cyc_b = dmg_dir.join("cyc_b");
        symlink(&cyc_b, &cyc_a).expect("cyc_a");
        symlink(&cyc_a, &cyc_b).expect("cyc_b");

        cache_dir
    };

    // 1. DryRun, Permanent, and Shred must all succeed and leave external targets untouched.
    for (idx, mode) in [
        DeletionMode::DryRun,
        DeletionMode::Permanent,
        DeletionMode::Shred,
    ]
    .into_iter()
    .enumerate()
    {
        let dir_name = format!("com.brave.Browser-{idx}");
        let target_dir = seed_sparkle_cache_dir(&dir_name);
        let item = make_file_item(
            &format!("sparkle-{mode:?}"),
            target_dir.clone(),
            Some(caches_root.clone()),
            4096,
        );
        let summary = guard
            .execute_clean(
                &[item],
                mode,
                false,
                &inspector,
                Some(&db),
                &CancellationToken::new(),
            )
            .unwrap_or_else(|e| panic!("Sparkle cache clean failed in {mode:?}: {e}"));
        assert_eq!(summary.succeeded_count, 1);

        if mode == DeletionMode::DryRun {
            assert!(target_dir.exists(), "DryRun must preserve cache dir");
        } else {
            assert!(
                !target_dir.exists(),
                "cache dir must be removed in {mode:?}"
            );
        }
        assert!(
            applications_dir.is_dir(),
            "external /Applications dir must survive {mode:?}"
        );
        assert_eq!(
            std::fs::read(&app_plist).expect("read plist"),
            b"<plist>keep-applications-intact</plist>",
            "files inside symlinked external dir must remain untouched in {mode:?}"
        );
        assert_eq!(
            std::fs::read(&outside_file).expect("read outside"),
            b"OUTSIDE-DATA-MUST-SURVIVE",
            "outside file must remain untouched and unshredded in {mode:?}"
        );
    }

    // 2. Trash mode must not reject with SafetyViolation; when Trash succeeds it moves the cache
    //    dir safely while leaving external symlink targets completely untouched.
    let trash_dir_name = format!("com.brave.Browser-trash-{}", std::process::id());
    let trash_target_dir = seed_sparkle_cache_dir(&trash_dir_name);
    let trash_item = make_file_item(
        "sparkle-Trash",
        trash_target_dir.clone(),
        Some(caches_root.clone()),
        4096,
    );
    let trash_sum = guard
        .execute_clean(
            &[trash_item],
            DeletionMode::Trash,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("Trash clean on Sparkle cache dir must not fail with SafetyViolation");
    if trash_sum.succeeded_count == 1 {
        assert!(!trash_target_dir.exists());
        assert_eq!(trash_sum.outcomes[0].outcome, "Trashed");
        #[cfg(target_os = "linux")]
        if let Ok(items) = trash::os_limited::list() {
            let matching: Vec<_> = items
                .into_iter()
                .filter(|t| t.name.to_string_lossy() == trash_dir_name)
                .collect();
            if !matching.is_empty()
                && let Err(err) = trash::os_limited::purge_all(matching)
            {
                eprintln!("cleanup trash warning: {err}");
            }
        }
    } else {
        assert_eq!(trash_sum.outcomes[0].outcome, "Failed");
    }
    assert!(applications_dir.is_dir());
    assert_eq!(
        std::fs::read(&app_plist).expect("read plist"),
        b"<plist>keep-applications-intact</plist>"
    );
    assert_eq!(
        std::fs::read(&outside_file).expect("read outside"),
        b"OUTSIDE-DATA-MUST-SURVIVE"
    );

    // 3. Real symlink escapes (direct symlink or traversing through a symlink parent) are still
    //    strictly rejected with SafetyViolation(SymlinkEscape).
    let escape_parent = caches_root.join("escape-parent");
    symlink(&applications_dir, &escape_parent).expect("symlink parent");
    let escaped_child = escape_parent.join("Brave Browser.app/Contents/Info.plist");
    let escape_item = make_file_item("real-escape", escaped_child, Some(caches_root), 64);
    for mode in [
        DeletionMode::DryRun,
        DeletionMode::Trash,
        DeletionMode::Permanent,
        DeletionMode::Shred,
    ] {
        let err = guard
            .execute_clean(
                std::slice::from_ref(&escape_item),
                mode,
                false,
                &inspector,
                Some(&db),
                &CancellationToken::new(),
            )
            .expect_err(
                "traversing symlink parent to delete outside allowed_root must be rejected",
            );
        assert!(
            matches!(
                err,
                BroomieError::SafetyViolation(SafetyError::SymlinkEscape { .. })
            ),
            "expected SymlinkEscape in {mode:?}, got {err:?}"
        );
    }
    assert_eq!(
        std::fs::read(&app_plist).expect("read plist"),
        b"<plist>keep-applications-intact</plist>"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn macos_cleaner_scan_and_clean_items_handles_brave_sparkle_symlink_end_to_end() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let caches_root = home.join("Library/Caches");
    let dmg_dir = caches_root.join(
        "com.brave.Browser/org.sparkle-project.Sparkle/PersistentDownloads/BJfVLdLVK/Brave Browser 200.62",
    );
    std::fs::create_dir_all(&dmg_dir).expect("mkdir dmg_dir");
    std::fs::write(dmg_dir.join("Brave Browser.app.tmp"), b"sparkle-dmg-bytes").expect("write");
    // Exact Sparkle DMG symlink pattern from Bug #1: trailing space `" "` -> `/Applications`
    symlink(Path::new("/Applications"), dmg_dir.join(" ")).expect("symlink /Applications");

    let mac_profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "27.2".to_string(),
        },
        arch: "arm64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let paths = StandardPaths::for_home(home);
    let inspector = MockProcessBackend::default();
    let scan_ctx = ScanContext {
        profile: &mac_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    // 1. Scan via MacosSystemCleaner directly (works cross-platform on Linux CI too) and verify
    //    it emits ~/Library/Caches/com.brave.Browser with allowed_root = ~/Library/Caches.
    let scanned_items = MacosSystemCleaner
        .scan(&scan_ctx, &CancellationToken::new())
        .await
        .expect("MacosSystemCleaner::scan");
    let brave_item = scanned_items
        .into_iter()
        .find(|i| i.path == caches_root.join("com.brave.Browser"))
        .expect("system.macos must find com.brave.Browser");
    assert_eq!(
        brave_item.allowed_root.as_deref(),
        Some(caches_root.as_path())
    );

    let db = StorageDb::open_in_memory().expect("db");
    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    let backend = RealCoreBackend::with_context(mac_profile, paths, cfg, Some(db))
        .expect("backend")
        .with_process_backends(
            std::sync::Arc::new(MockProcessBackend::default()),
            std::sync::Arc::new(MockProcessBackend::default()),
        );

    // 2. CleanItems in Permanent mode must succeed and remove com.brave.Browser cleanly.
    let (clean_tx, mut clean_rx) = tokio::sync::mpsc::channel(32);
    backend
        .execute(
            CoreCommand::CleanItems {
                items: vec![brave_item],
                mode: DeletionMode::Permanent,
                allow_active: false,
            },
            clean_tx,
            CancellationToken::new(),
        )
        .await
        .expect("CleanItems must succeed on Sparkle symlink directory");
    let mut clean_summary = None;
    while let Ok(ev) = clean_rx.try_recv() {
        if let CoreEvent::CleanCompleted(s) = ev {
            clean_summary = Some(s);
        }
    }
    let clean_summary = clean_summary.expect("CleanCompleted");
    assert_eq!(clean_summary.succeeded_count, 1);
    assert!(!caches_root.join("com.brave.Browser").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn apply_smart_care_safe_cleans_sparkle_symlink_cache_dir_and_rejects_real_escape() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let caches_root = home.join("Library/Caches");
    let applications_dir = tmp.path().join("Applications");
    let app_plist = applications_dir.join("Brave Browser.app/Contents/Info.plist");
    std::fs::create_dir_all(app_plist.parent().expect("plist parent")).expect("mkdir app");
    std::fs::write(&app_plist, b"<plist>smart-care-keep-apps</plist>").expect("write plist");

    let dir_name = format!("com.brave.Browser-smartcare-{}", std::process::id());
    let brave_cache = caches_root.join(&dir_name);
    let dmg_dir = brave_cache
        .join("org.sparkle-project.Sparkle/PersistentDownloads/BJfVLdLVK/Brave Browser 200.62");
    std::fs::create_dir_all(&dmg_dir).expect("mkdir dmg_dir");
    std::fs::write(dmg_dir.join("Brave Browser.app.tmp"), b"sparkle-dmg-bytes").expect("write");
    symlink(&applications_dir, dmg_dir.join(" ")).expect("symlink space -> /Applications");

    let mac_profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "27.2".to_string(),
        },
        arch: "arm64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let paths = StandardPaths::for_home(home);
    let inspector = MockProcessBackend::default();
    let scan_ctx = ScanContext {
        profile: &mac_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let brave_item = MacosSystemCleaner
        .scan(&scan_ctx, &CancellationToken::new())
        .await
        .expect("MacosSystemCleaner::scan")
        .into_iter()
        .find(|i| i.path == brave_cache)
        .expect("system.macos must discover Sparkle cache directory");
    assert_eq!(brave_item.risk, RiskLevel::Safe);
    assert_eq!(
        brave_item.allowed_root.as_deref(),
        Some(caches_root.as_path())
    );

    let db = StorageDb::open_in_memory().expect("db");
    let backend =
        RealCoreBackend::with_context(mac_profile, paths, BroomieConfig::default(), Some(db))
            .expect("backend")
            .with_process_backends(
                std::sync::Arc::new(MockProcessBackend::default()),
                std::sync::Arc::new(MockProcessBackend::default()),
            );

    // 1. ApplySmartCareSafe dry-run succeeds cleanly without mutating.
    let (dry_tx, mut dry_rx) = tokio::sync::mpsc::channel(16);
    backend
        .execute(
            CoreCommand::ApplySmartCareSafe {
                items: vec![brave_item.clone()],
                dry_run: true,
            },
            dry_tx,
            CancellationToken::new(),
        )
        .await
        .expect("ApplySmartCareSafe dry-run must succeed");
    let mut dry_res = None;
    while let Ok(ev) = dry_rx.try_recv() {
        if let CoreEvent::SmartCareApplied(res) = ev {
            dry_res = Some(res);
        }
    }
    let dry_res = dry_res.expect("SmartCareApplied dry-run");
    assert_eq!(dry_res.clean_summary.succeeded_count, 1);
    assert!(brave_cache.exists());

    // 2. ApplySmartCareSafe live (Trash mode) must NOT fail with SafetyViolation(SymlinkEscape).
    let (live_tx, mut live_rx) = tokio::sync::mpsc::channel(16);
    backend
        .execute(
            CoreCommand::ApplySmartCareSafe {
                items: vec![brave_item],
                dry_run: false,
            },
            live_tx,
            CancellationToken::new(),
        )
        .await
        .expect("ApplySmartCareSafe must not fail with SymlinkEscape on Sparkle cache dir");
    let mut live_res = None;
    while let Ok(ev) = live_rx.try_recv() {
        if let CoreEvent::SmartCareApplied(res) = ev {
            live_res = Some(res);
        }
    }
    let live_res = live_res.expect("SmartCareApplied live");
    assert_eq!(live_res.clean_summary.mode, DeletionMode::Trash);
    if live_res.clean_summary.succeeded_count == 1 {
        assert!(!brave_cache.exists());
        assert_eq!(live_res.clean_summary.outcomes[0].outcome, "Trashed");
        #[cfg(target_os = "linux")]
        if let Ok(items) = trash::os_limited::list() {
            let matching: Vec<_> = items
                .into_iter()
                .filter(|t| t.name.to_string_lossy() == dir_name)
                .collect();
            if !matching.is_empty()
                && let Err(err) = trash::os_limited::purge_all(matching)
            {
                eprintln!("cleanup trash warning: {err}");
            }
        }
    } else {
        assert_eq!(live_res.clean_summary.outcomes[0].outcome, "Failed");
    }
    assert!(applications_dir.is_dir());
    assert_eq!(
        std::fs::read(&app_plist).expect("read plist"),
        b"<plist>smart-care-keep-apps</plist>"
    );

    // 3. Real symlink escape fed into ApplySmartCareSafe (traversing a symlinked parent or
    //    targeting a direct escaping symlink) must STILL be rejected with SymlinkEscape.
    let escape_parent = caches_root.join("smartcare-escape-parent");
    symlink(&applications_dir, &escape_parent).expect("symlink parent");
    let direct_escape = caches_root.join("smartcare-direct-escape");
    symlink(&applications_dir, &direct_escape).expect("direct symlink");

    for probe in [
        escape_parent.join("Brave Browser.app/Contents/Info.plist"),
        direct_escape,
    ] {
        let escape_item = make_file_item("smartcare-escape", probe, Some(caches_root.clone()), 32);
        let (esc_tx, _esc_rx) = tokio::sync::mpsc::channel(16);
        let err = backend
            .execute(
                CoreCommand::ApplySmartCareSafe {
                    items: vec![escape_item],
                    dry_run: false,
                },
                esc_tx,
                CancellationToken::new(),
            )
            .await
            .expect_err("real symlink escape via ApplySmartCareSafe must fail with SymlinkEscape");
        assert!(
            matches!(
                err,
                BroomieError::SafetyViolation(SafetyError::SymlinkEscape { .. })
            ),
            "expected SymlinkEscape, got {err:?}"
        );
    }
    assert_eq!(
        std::fs::read(&app_plist).expect("read plist"),
        b"<plist>smart-care-keep-apps</plist>"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn vanished_targets_skip_cleanly_without_failing_while_rejecting_missing_escapes() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home-user");
    let caches_root = home.join("Library/Caches");
    let zed_cache = caches_root.join("Zed");
    let outside_dir = tmp.path().join("outside-sensitive");
    std::fs::create_dir_all(&zed_cache).expect("mkdir zed_cache");
    std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
    std::fs::create_dir_all(home.join(".ssh")).expect("mkdir .ssh");
    std::fs::write(zed_cache.join("index.db"), b"zed-cache-bytes").expect("write zed");

    let mac_profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "27.2".to_string(),
        },
        arch: "arm64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let paths = StandardPaths::for_home(home.clone());
    let inspector = MockProcessBackend::default();
    let scan_ctx = ScanContext {
        profile: &mac_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    // Scan while Zed cache exists (matches MacosSystemCleaner -> Smart Care -> ApplySmartCareSafe flow).
    let zed_item = MacosSystemCleaner
        .scan(&scan_ctx, &CancellationToken::new())
        .await
        .expect("MacosSystemCleaner::scan")
        .into_iter()
        .find(|i| i.path == zed_cache)
        .expect("system.macos must discover Library/Caches/Zed");

    // Target vanishes between scan and clean (e.g. background app cleanup / concurrent session).
    std::fs::remove_dir_all(&zed_cache).expect("remove zed_cache before clean");
    assert!(!zed_cache.exists());

    let db = StorageDb::open_in_memory().expect("db");
    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    let backend = RealCoreBackend::with_context(mac_profile.clone(), paths.clone(), cfg, Some(db))
        .expect("backend")
        .with_process_backends(
            std::sync::Arc::new(MockProcessBackend::default()),
            std::sync::Arc::new(MockProcessBackend::default()),
        );

    // 1. ApplySmartCareSafe (dry_run: true and dry_run: false) skips vanished targets instead of failing.
    for dry_run in [true, false] {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        backend
            .execute(
                CoreCommand::ApplySmartCareSafe {
                    items: vec![zed_item.clone()],
                    dry_run,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect("ApplySmartCareSafe must skip vanished target cleanly");
        let mut applied = None;
        while let Ok(ev) = rx.try_recv() {
            if let CoreEvent::SmartCareApplied(res) = ev {
                applied = Some(res);
            }
        }
        let applied = applied.expect("SmartCareApplied");
        assert_eq!(applied.clean_summary.failed_count, 0, "dry_run={dry_run}");
        assert_eq!(
            applied.clean_summary.succeeded_count, 0,
            "dry_run={dry_run}"
        );
        assert_eq!(applied.clean_summary.skipped_count, 1, "dry_run={dry_run}");
        assert_eq!(applied.clean_summary.freed_bytes, 0, "dry_run={dry_run}");
        assert_eq!(applied.clean_summary.outcomes.len(), 1);
        assert_eq!(applied.clean_summary.outcomes[0].outcome, "Skipped");
        assert!(
            applied.clean_summary.outcomes[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("no longer exists")),
            "unexpected skip reason: {:?}",
            applied.clean_summary.outcomes[0].error
        );
    }

    // 2. CoreCommand::CleanItems across Trash, Permanent, Shred, and DryRun skips vanished targets.
    let audit_db = StorageDb::open_in_memory().expect("audit db");
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let vanished_file = caches_root.join("vanished-item.bin");
    let vanished_file_item = make_file_item(
        "vanished-file",
        vanished_file,
        Some(caches_root.clone()),
        4096,
    );

    for mode in [
        DeletionMode::DryRun,
        DeletionMode::Trash,
        DeletionMode::Permanent,
        DeletionMode::Shred,
    ] {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        backend
            .execute(
                CoreCommand::CleanItems {
                    items: vec![vanished_file_item.clone()],
                    mode,
                    allow_active: false,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect("CleanItems must not fail on vanished target");
        let mut summary = None;
        while let Ok(ev) = rx.try_recv() {
            if let CoreEvent::CleanCompleted(s) = ev {
                summary = Some(s);
            }
        }
        let summary = summary.expect("CleanCompleted");
        assert_eq!(summary.failed_count, 0, "mode={mode:?}");
        assert_eq!(summary.succeeded_count, 0, "mode={mode:?}");
        assert_eq!(summary.skipped_count, 1, "mode={mode:?}");
        assert_eq!(summary.freed_bytes, 0, "mode={mode:?}");
        assert_eq!(summary.outcomes[0].outcome, "Skipped", "mode={mode:?}");

        // Direct SafetyGuard execution with StorageDb records "Skipped" in SQLite audit_logs.
        let direct = guard
            .execute_clean(
                std::slice::from_ref(&vanished_file_item),
                mode,
                false,
                &inspector,
                Some(&audit_db),
                &CancellationToken::new(),
            )
            .expect("direct execute_clean");
        assert_eq!(direct.skipped_count, 1);
        assert_eq!(direct.failed_count, 0);
        assert_eq!(direct.outcomes[0].outcome, "Skipped");
    }

    let logs = audit_db.list_audit_logs(10).expect("audit logs");
    assert_eq!(logs.len(), 4);
    for log in &logs {
        assert_eq!(log.outcome, "Skipped");
        assert!(
            log.error_msg
                .as_deref()
                .is_some_and(|m| m.contains("no longer exists")),
            "unexpected audit error_msg: {:?}",
            log.error_msg
        );
    }

    // 3. Elevated vanished FileDelete target is skipped cleanly without invoking ElevationRunner.
    let mut elev_vanished = vanished_file_item.clone();
    elev_vanished.requires_elevation = Some(
        ElevationPlan::for_command(&mac_profile, "rm", &["-rf"], "Clean missing").expect("plan"),
    );
    let runner = broomie_core::platform::MockElevationRunner::new().with_passwordless(true);
    let elev_summary = guard
        .execute_clean_elevated_with_progress(
            &[elev_vanished],
            DeletionMode::Permanent,
            false,
            &broomie_core::platform::ElevationCredential::NativePrompt,
            &runner,
            &inspector,
            Some(&audit_db),
            &CancellationToken::new(),
            None,
        )
        .expect("elevated clean must skip vanished target cleanly");
    assert_eq!(elev_summary.failed_count, 0);
    assert_eq!(elev_summary.skipped_count, 1);
    assert_eq!(elev_summary.freed_bytes, 0);
    assert_eq!(elev_summary.outcomes[0].outcome, "Skipped");
    assert!(
        runner.executed_commands().is_empty(),
        "must not spawn elevated helper for already-vanished target"
    );

    // 4. Child files disappearing mid-directory-cleanup never abort directory deletion.
    let race_dir = caches_root.join("vanishing-children");
    std::fs::create_dir_all(&race_dir).expect("mkdir race_dir");
    let mut child_paths = Vec::new();
    for i in 0..80 {
        let p = race_dir.join(format!("chunk-{i:03}.tmp"));
        std::fs::write(&p, b"transient").expect("write child");
        child_paths.push(p);
    }
    let remover = std::thread::spawn(move || {
        for p in child_paths {
            if let Err(err) = std::fs::remove_file(p) {
                assert_eq!(
                    err.kind(),
                    std::io::ErrorKind::NotFound,
                    "unexpected concurrent remove_file error: {err}"
                );
            }
        }
    });
    let race_item = make_file_item("race-dir", race_dir.clone(), Some(caches_root.clone()), 800);
    let race_summary = guard
        .execute_clean(
            &[race_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&audit_db),
            &CancellationToken::new(),
        )
        .expect("concurrently shrinking directory must clean without failing");
    remover.join().expect("remover thread");
    assert_eq!(race_summary.failed_count, 0);
    assert_eq!(race_summary.succeeded_count, 1);
    assert!(!race_dir.exists());

    // 5. Real SymlinkEscape and ProtectedPath violations on nonexistent targets are STILL rejected.
    let escape_parent = caches_root.join("escape-parent-missing");
    symlink(&outside_dir, &escape_parent).expect("symlink escape_parent");
    let broken_escape = caches_root.join("broken-escape-link");
    symlink(outside_dir.join("never-created"), &broken_escape).expect("broken escape symlink");

    for escape_probe in [escape_parent.join("missing.dat"), broken_escape] {
        let escape_item = make_file_item(
            "missing-escape",
            escape_probe,
            Some(caches_root.clone()),
            64,
        );
        let err = guard
            .execute_clean(
                std::slice::from_ref(&escape_item),
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect_err("nonexistent target via symlink escape must still fail with SymlinkEscape");
        assert!(
            matches!(
                err,
                BroomieError::SafetyViolation(SafetyError::SymlinkEscape { .. })
            ),
            "expected SymlinkEscape, got {err:?}"
        );

        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let smartcare_err = backend
            .execute(
                CoreCommand::ApplySmartCareSafe {
                    items: vec![escape_item],
                    dry_run: false,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect_err("ApplySmartCareSafe must still reject missing symlink escape");
        assert!(
            matches!(
                smartcare_err,
                BroomieError::SafetyViolation(SafetyError::SymlinkEscape { .. })
            ),
            "expected SymlinkEscape from ApplySmartCareSafe, got {smartcare_err:?}"
        );
    }

    for protected_probe in [
        home.join(".ssh/id_missing"),
        caches_root.join("missing-repo/.git"),
    ] {
        let protected_item = make_file_item("missing-protected", protected_probe, None, 64);
        let err = guard
            .execute_clean(
                &[protected_item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect_err("nonexistent protected path must still fail with ProtectedPath");
        assert!(
            matches!(
                err,
                BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
            ),
            "expected ProtectedPath, got {err:?}"
        );
    }
}

#[test]
fn dev_cache_ephemeral_git_checkouts_allowed_while_user_repos_and_env_remain_protected() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("db");
    let inspector = MockProcessBackend::default();

    // 1. SwiftPM `.build/checkouts/<dep>/.git` succeeds in Trash & Permanent modes.
    for (label, mode) in [
        ("spm-trash", DeletionMode::Trash),
        ("spm-perm", DeletionMode::Permanent),
    ] {
        let project_root = home
            .join("Projects")
            .join(format!("bino-api-client-{label}"));
        let build_dir = project_root.join(".build");
        let alamofire_git = build_dir.join("checkouts/Alamofire/.git/objects/ab");
        std::fs::create_dir_all(&alamofire_git).expect("mkdir spm git");
        std::fs::write(alamofire_git.join("cdef"), b"git-pack").expect("write pack");

        let item = make_file_item(label, build_dir.clone(), Some(project_root), 1024);
        let sum = guard
            .execute_clean(
                &[item],
                mode,
                false,
                &inspector,
                Some(&db),
                &CancellationToken::new(),
            )
            .unwrap_or_else(|e| panic!("SwiftPM .build clean in {mode:?} must not fail: {e:?}"));

        if mode == DeletionMode::Permanent {
            assert_eq!(sum.succeeded_count, 1);
            assert!(!build_dir.exists());
        } else if sum.succeeded_count == 1 {
            assert!(!build_dir.exists());
            #[cfg(target_os = "linux")]
            if let Ok(items) = trash::os_limited::list() {
                let matching: Vec<_> = items
                    .into_iter()
                    .filter(|t| t.name.to_string_lossy() == ".build")
                    .collect();
                if !matching.is_empty()
                    && let Err(err) = trash::os_limited::purge_all(matching)
                {
                    eprintln!("cleanup trash warning: {err}");
                }
            }
        } else {
            assert_eq!(sum.outcomes[0].outcome, "Failed");
        }
    }

    // 2. Xcode DerivedData SourcePackages/checkouts, Cargo .cargo/git/checkouts, Pods, and
    //    node_modules nested `.git` checkouts succeed when cleaning those cache directories.
    let derived_proj = home.join("Library/Developer/Xcode/DerivedData/Bino-abc123");
    let derived_git = derived_proj.join("SourcePackages/checkouts/Kingfisher/.git/refs");
    std::fs::create_dir_all(&derived_git).expect("mkdir DerivedData git");
    std::fs::write(derived_git.join("HEAD"), b"ref: refs/heads/main").expect("write HEAD");

    let cargo_git_cache = home.join(".cargo/git");
    let cargo_checkout_git = cargo_git_cache.join("checkouts/my-crate-1234/abcdef/.git/objects");
    std::fs::create_dir_all(&cargo_checkout_git).expect("mkdir cargo git");
    std::fs::write(cargo_checkout_git.join("pack"), b"cargo").expect("write cargo");

    let pods_dir = home.join("Projects/ios-app/Pods");
    let pods_git = pods_dir.join("AFNetworking/.git");
    std::fs::create_dir_all(&pods_git).expect("mkdir Pods git");
    std::fs::write(pods_git.join("config"), b"[core]").expect("write pods config");

    let node_modules_dir = home.join("Projects/web-app/node_modules");
    let nm_git = node_modules_dir.join("some-pkg/.git");
    std::fs::create_dir_all(&nm_git).expect("mkdir node_modules git");
    std::fs::write(nm_git.join("HEAD"), b"HEAD").expect("write nm HEAD");

    for (id, target, allowed_root) in [
        (
            "xcode-derived",
            derived_proj.clone(),
            derived_proj.parent().map(Path::to_path_buf),
        ),
        (
            "cargo-git",
            cargo_git_cache.clone(),
            cargo_git_cache.parent().map(Path::to_path_buf),
        ),
        (
            "pods",
            pods_dir.clone(),
            pods_dir.parent().map(Path::to_path_buf),
        ),
        (
            "node-modules",
            node_modules_dir.clone(),
            node_modules_dir.parent().map(Path::to_path_buf),
        ),
    ] {
        let item = make_file_item(id, target.clone(), allowed_root, 512);
        let sum = guard
            .execute_clean(
                &[item],
                DeletionMode::Permanent,
                false,
                &inspector,
                Some(&db),
                &CancellationToken::new(),
            )
            .unwrap_or_else(|e| panic!("cache {id} clean must succeed: {e:?}"));
        assert_eq!(sum.succeeded_count, 1);
        assert!(!target.exists());
    }

    // 3. Real user repository `.git` (both direct target and nested inside a user project root)
    //    MUST STILL be strictly rejected with SafetyError::ProtectedPath.
    let user_repo = home.join("Projects/real-user-repo");
    let user_repo_git = user_repo.join(".git");
    std::fs::create_dir_all(user_repo_git.join("objects")).expect("mkdir user repo git");
    std::fs::write(user_repo_git.join("HEAD"), b"ref: refs/heads/main").expect("write user HEAD");

    for (id, target) in [
        ("user-repo-root", user_repo.clone()),
        ("user-repo-git-direct", user_repo_git.clone()),
    ] {
        for mode in [DeletionMode::Trash, DeletionMode::Permanent] {
            let item = make_file_item(id, target.clone(), Some(home.join("Projects")), 256);
            let err = guard
                .execute_clean(
                    &[item],
                    mode,
                    false,
                    &inspector,
                    Some(&db),
                    &CancellationToken::new(),
                )
                .expect_err("real user repo .git must remain strictly protected");
            assert!(
                matches!(
                    err,
                    BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
                ),
                "expected ProtectedPath for {id} in {mode:?}, got {err:?}"
            );
            assert!(user_repo_git.join("HEAD").exists());
        }
    }

    // 4. `.env` or `.ssh` inside `.build/checkouts/Alamofire/` MUST STILL be rejected.
    for (id, rel) in [
        ("spm-env", "checkouts/Alamofire/.env"),
        ("spm-env-local", "checkouts/Alamofire/.env.local"),
        ("spm-ssh", "checkouts/Alamofire/.ssh/id_rsa"),
    ] {
        let tainted_proj = home.join("Projects").join(format!("tainted-{id}"));
        let tainted_build = tainted_proj.join(".build");
        let secret_file = tainted_build.join(rel);
        std::fs::create_dir_all(secret_file.parent().expect("parent")).expect("mkdir parent");
        std::fs::write(&secret_file, b"SECRET=keep").expect("write secret");

        for mode in [DeletionMode::Trash, DeletionMode::Permanent] {
            let item = make_file_item(id, tainted_build.clone(), Some(tainted_proj.clone()), 128);
            let err = guard
                .execute_clean(
                    &[item],
                    mode,
                    false,
                    &inspector,
                    Some(&db),
                    &CancellationToken::new(),
                )
                .expect_err(".env / .ssh inside .build/checkouts must remain protected");
            assert!(
                matches!(
                    err,
                    BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
                ),
                "expected ProtectedPath for {id} in {mode:?}, got {err:?}"
            );
            assert!(secret_file.exists());
        }
    }

    // 5. Symlink inside `.build/checkouts/Alamofire/` pointing to user repo `.git` MUST fail.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let sym_proj = home.join("Projects/sym-spm");
        let sym_build = sym_proj.join(".build");
        let checkout_dir = sym_build.join("checkouts/Alamofire");
        std::fs::create_dir_all(&checkout_dir).expect("mkdir checkout");
        symlink(&user_repo_git, checkout_dir.join(".git")).expect("symlink .git");

        for mode in [DeletionMode::Trash, DeletionMode::Permanent] {
            let item = make_file_item("sym-spm-git", sym_build.clone(), Some(sym_proj.clone()), 64);
            let err = guard
                .execute_clean(
                    &[item],
                    mode,
                    false,
                    &inspector,
                    Some(&db),
                    &CancellationToken::new(),
                )
                .expect_err("symlink to real repo .git inside .build/checkouts must fail");
            assert!(
                matches!(
                    err,
                    BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
                ),
                "expected ProtectedPath for symlinked .git in {mode:?}, got {err:?}"
            );
            assert!(user_repo_git.join("HEAD").exists());
        }
    }
}

#[test]
fn safety_guard_cleans_agent_storage_and_selected_git_worktrees_without_touching_primary() {
    use std::collections::BTreeSet;
    use std::process::Command;

    use broomie_core::cleaners::{
        agent_storage_to_clean_items_with_inspector, git_worktrees_to_selected_clean_items,
        scan_agent_storage_with_inspector, scan_git_hygiene,
    };

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = home.join("Projects/wt-e2e");
    std::fs::create_dir_all(&repo).expect("mkdir repo");

    let run_git = |cwd: &Path, args: &[&str]| {
        let st = Command::new("git")
            .args(args)
            .current_dir(cwd)
            .status()
            .expect("git cmd");
        assert!(st.success(), "git {args:?} failed in {}", cwd.display());
    };
    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "test@example.com"]);
    run_git(&repo, &["config", "user.name", "Tester"]);
    std::fs::write(repo.join("README.md"), b"main\n").expect("write readme");
    std::fs::write(repo.join("payload.bin"), vec![1u8; 2048]).expect("write payload");
    run_git(&repo, &["add", "README.md", "payload.bin"]);
    run_git(&repo, &["commit", "-m", "init"]);

    let wt_clean = home.join(".worktrees/clean-wt");
    let wt_dirty = home.join(".worktrees/dirty-wt");
    let wt_orphan = home.join(".worktrees/orphan-wt");
    std::fs::create_dir_all(wt_clean.parent().expect("parent")).expect("mkdir wt parent");
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/clean",
            wt_clean.to_str().expect("utf8"),
        ],
    );
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/dirty",
            wt_dirty.to_str().expect("utf8"),
        ],
    );
    std::fs::write(wt_dirty.join("uncommitted.txt"), b"dirty\n").expect("write dirty");

    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/orphan",
            wt_orphan.to_str().expect("utf8"),
        ],
    );
    std::fs::remove_dir_all(&wt_orphan).expect("remove orphan checkout to simulate orphaned wt");

    // Also create stale Codex log in Agent Storage
    let codex_log = home.join(".codex/log/old-session.log");
    std::fs::create_dir_all(codex_log.parent().expect("parent")).expect("mkdir codex");
    std::fs::write(&codex_log, vec![9u8; 1024]).expect("write codex");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    let git_report = scan_git_hygiene(std::slice::from_ref(&repo), &cancel);
    let clean_info = git_report
        .worktrees
        .iter()
        .find(|w| w.worktree_name == "clean-wt")
        .expect("clean wt scanned");
    assert_eq!(
        std::fs::canonicalize(&clean_info.worktree_path).ok(),
        std::fs::canonicalize(&wt_clean).ok()
    );
    assert!(!clean_info.is_dirty);
    assert!(!clean_info.is_primary_worktree());

    let dirty_info = git_report
        .worktrees
        .iter()
        .find(|w| w.worktree_name == "dirty-wt")
        .expect("dirty wt scanned");
    assert_eq!(
        std::fs::canonicalize(&dirty_info.worktree_path).ok(),
        std::fs::canonicalize(&wt_dirty).ok()
    );
    assert!(dirty_info.is_dirty);
    assert!(!dirty_info.is_safe_for_select_all());

    let orphan_info = git_report
        .worktrees
        .iter()
        .find(|w| w.worktree_name == "orphan-wt")
        .expect("orphan wt scanned");
    assert!(orphan_info.is_orphaned);
    assert!(orphan_info.is_prunable);

    let mut selected_wt_ids = BTreeSet::new();
    selected_wt_ids.insert(clean_info.clean_item_id());
    selected_wt_ids.insert(orphan_info.clean_item_id());
    let wt_items = git_worktrees_to_selected_clean_items(&git_report, &selected_wt_ids);
    assert_eq!(wt_items.len(), 2);

    let wt_summary = guard
        .execute_clean(
            &wt_items,
            DeletionMode::Trash,
            false,
            &inspector,
            None,
            &cancel,
        )
        .expect("git worktree remove/prune batch");
    assert_eq!(wt_summary.succeeded_count, 2);
    assert!(wt_summary.freed_bytes >= 2048);
    assert!(!wt_clean.exists());
    assert!(!orphan_info.gitdir_admin_path.exists());
    // Primary repo & unselected dirty worktree remain untouched
    assert!(repo.join("README.md").exists());
    assert!(wt_dirty.exists());

    // Now test explicit forced removal of dirty worktree
    let mut dirty_sel = BTreeSet::new();
    dirty_sel.insert(dirty_info.clean_item_id());
    let dirty_items = git_worktrees_to_selected_clean_items(&git_report, &dirty_sel);
    assert_eq!(dirty_items.len(), 1);
    let dirty_summary = guard
        .execute_clean(
            &dirty_items,
            DeletionMode::Trash,
            false,
            &inspector,
            None,
            &cancel,
        )
        .expect("forced dirty worktree remove");
    assert_eq!(dirty_summary.succeeded_count, 1);
    assert!(!wt_dirty.exists());

    // Test AgentStorage real cleanup in Permanent mode
    let ag_report = scan_agent_storage_with_inspector(&paths, &inspector, &cancel);
    let ag_items = agent_storage_to_clean_items_with_inspector(&ag_report, &inspector);
    assert!(!ag_items.is_empty());
    let ag_summary = guard
        .execute_clean(
            &ag_items,
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &cancel,
        )
        .expect("agent storage clean");
    assert!(ag_summary.succeeded_count >= 1);
    assert!(!codex_log.exists());
}

#[test]
fn safety_guard_rejects_tmp_roots_and_permits_validated_children() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    for root in ["/tmp", "/var", "/var/tmp"] {
        let root_path = Path::new(root);
        assert!(
            guard.is_protected_path(root_path),
            "{root} itself must be marked protected"
        );
        let err_no_root = guard
            .validate_path(root_path, None)
            .expect_err("root must be rejected without allowed_root");
        assert!(matches!(err_no_root, SafetyError::ProtectedPath { .. }));

        let err_self_root = guard
            .validate_path(root_path, Some(root_path))
            .expect_err("root must be rejected even when allowed_root == root");
        assert!(matches!(err_self_root, SafetyError::ProtectedPath { .. }));
    }

    // Validating and cleaning a child inside `/tmp` with `allowed_root = Some("/tmp")` succeeds.
    if Path::new("/tmp").is_dir()
        && let Ok(sys_td) = TempDir::new_in("/tmp")
    {
        let child_dir = sys_td.path().join("broomie-safety-child");
        let child_file = child_dir.join("stale.tmp");
        if std::fs::create_dir_all(&child_dir).is_ok()
            && std::fs::write(&child_file, b"tmp-bytes").is_ok()
        {
            guard
                .validate_path(&child_dir, Some(Path::new("/tmp")))
                .expect("child inside /tmp with allowed_root=/tmp must validate");

            let cross_err = guard
                .validate_path(&child_dir, Some(Path::new("/var/tmp")))
                .expect_err("child inside /tmp with allowed_root=/var/tmp must be rejected");
            assert!(matches!(cross_err, SafetyError::SymlinkEscape { .. }));

            let item = make_file_item(
                "tmp-child",
                child_dir.clone(),
                Some(PathBuf::from("/tmp")),
                9,
            );
            let sum = guard
                .execute_clean(
                    &[item],
                    DeletionMode::Permanent,
                    false,
                    &inspector,
                    None,
                    &CancellationToken::new(),
                )
                .expect("clean child inside /tmp");
            assert_eq!(sum.succeeded_count, 1);
            assert!(!child_dir.exists());
        }
    }

    if Path::new("/var/tmp").is_dir()
        && let Ok(var_td) = TempDir::new_in("/var/tmp")
    {
        let child_file = var_td.path().join("broomie-var-tmp-child.tmp");
        std::fs::write(&child_file, b"var-tmp-bytes").expect("write var/tmp child");
        guard
            .validate_path(&child_file, Some(Path::new("/var/tmp")))
            .expect("child inside /var/tmp with allowed_root=/var/tmp must validate");

        let item = make_file_item(
            "var-tmp-child",
            child_file.clone(),
            Some(PathBuf::from("/var/tmp")),
            13,
        );
        let sum = guard
            .execute_clean(
                &[item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("clean child inside /var/tmp");
        assert_eq!(sum.succeeded_count, 1);
        assert!(!child_file.exists());
    }
}

#[allow(clippy::expect_used)]
#[tokio::test]
async fn prek_and_known_tool_cache_git_checkouts_clean_via_smart_care_while_real_repos_remain_protected()
 {
    use broomie_core::cleaners::CleanerModule as _;
    use broomie_core::cleaners::ScanContext as CleanerScanContext;
    use broomie_core::cleaners::dev::PythonDevCleaner;
    use broomie_core::cleaners::system::CommonSystemCleaner;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let xdg_cache = home.join(".cache");
    let mac_caches = home.join("Library/Caches");

    // 1. Exact reproduction of Bug #1: ~/.cache/prek/repos/<hash>/.git + pre-commit/uv/pip/Homebrew/pub-cache
    let prek_cache = xdg_cache.join("prek");
    let prek_git = prek_cache.join("repos/a493c81a4fb2c117/.git/objects/ab");
    std::fs::create_dir_all(&prek_git).expect("mkdir prek git");
    std::fs::write(prek_git.join("cdef"), b"prek-git-pack").expect("write prek pack");
    std::fs::write(
        prek_cache.join("repos/a493c81a4fb2c117/.git/HEAD"),
        b"ref: refs/heads/main\n",
    )
    .expect("write prek HEAD");

    let precommit_cache = xdg_cache.join("pre-commit");
    let precommit_git = precommit_cache.join("repo1a2b3c4d/.git");
    std::fs::create_dir_all(&precommit_git).expect("mkdir pre-commit git");
    std::fs::write(precommit_git.join("HEAD"), b"ref: refs/heads/main\n")
        .expect("write pre-commit HEAD");

    let mac_prek_cache = mac_caches.join("prek");
    let mac_prek_git = mac_prek_cache.join("repos/feedface1234/.git");
    std::fs::create_dir_all(&mac_prek_git).expect("mkdir mac prek git");
    std::fs::write(mac_prek_git.join("HEAD"), b"HEAD\n").expect("write mac prek HEAD");

    let uv_cache = xdg_cache.join("uv");
    let uv_git = uv_cache.join("git-v0/db/deadbeef/.git");
    std::fs::create_dir_all(&uv_git).expect("mkdir uv git");
    std::fs::write(uv_git.join("HEAD"), b"HEAD\n").expect("write uv HEAD");

    let pip_cache = xdg_cache.join("pip");
    let pip_git = pip_cache.join("vcs/myrepo/.git");
    std::fs::create_dir_all(&pip_git).expect("mkdir pip git");
    std::fs::write(pip_git.join("HEAD"), b"HEAD\n").expect("write pip HEAD");

    let brew_cache = mac_caches.join("Homebrew");
    let brew_git = brew_cache.join("downloads/formula--git/.git");
    std::fs::create_dir_all(&brew_git).expect("mkdir brew git");
    std::fs::write(brew_git.join("HEAD"), b"HEAD\n").expect("write brew HEAD");

    let pub_cache = home.join(".pub-cache");
    let pub_git = pub_cache.join("git/pkg-1234/.git");
    std::fs::create_dir_all(&pub_git).expect("mkdir pub git");
    std::fs::write(pub_git.join("HEAD"), b"HEAD\n").expect("write pub HEAD");

    let mac_profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "27.2".to_string(),
        },
        arch: "arm64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let paths = StandardPaths::for_home(home.clone());
    let inspector = MockProcessBackend::default();
    let scan_ctx = CleanerScanContext {
        profile: &mac_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    // PythonDevCleaner discovers prek & pre-commit as Safe; CommonSystemCleaner skips prek.
    let python_items = PythonDevCleaner
        .scan(&scan_ctx, &CancellationToken::new())
        .await
        .expect("PythonDevCleaner scan");
    let prek_item = python_items
        .iter()
        .find(|i| i.path == prek_cache && i.label == "prek Hook Cache")
        .expect("PythonDevCleaner must discover ~/.cache/prek")
        .clone();
    let precommit_item = python_items
        .iter()
        .find(|i| i.path == precommit_cache && i.label == "pre-commit Hook Cache")
        .expect("PythonDevCleaner must discover ~/.cache/pre-commit")
        .clone();
    assert_eq!(prek_item.risk, RiskLevel::Safe);
    assert!(prek_item.selected_by_default);

    let common_items = CommonSystemCleaner
        .scan(&scan_ctx, &CancellationToken::new())
        .await
        .expect("CommonSystemCleaner scan");
    assert!(
        !common_items.iter().any(|i| i.path == prek_cache),
        "CommonSystemCleaner must not duplicate ~/.cache/prek"
    );

    // ApplySmartCareSafe dry-run and live Trash succeed on prek & pre-commit without SafetyViolation.
    let db = StorageDb::open_in_memory().expect("db");
    let backend = RealCoreBackend::with_context(
        mac_profile,
        paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )
    .expect("backend")
    .with_process_backends(
        std::sync::Arc::new(MockProcessBackend::default()),
        std::sync::Arc::new(MockProcessBackend::default()),
    );

    for dry_run in [true, false] {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        backend
            .execute(
                CoreCommand::ApplySmartCareSafe {
                    items: vec![prek_item.clone(), precommit_item.clone()],
                    dry_run,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "ApplySmartCareSafe (dry_run={dry_run}) must not fail on prek/pre-commit: {e:?}"
                )
            });
        let mut applied = None;
        while let Ok(ev) = rx.try_recv() {
            if let CoreEvent::SmartCareApplied(res) = ev {
                applied = Some(res);
            }
        }
        let applied = applied.expect("SmartCareApplied");
        assert_eq!(applied.clean_summary.failed_count, 0, "dry_run={dry_run}");
        if !dry_run {
            assert_eq!(
                applied.clean_summary.skipped_count, 0,
                "isolated MockProcessBackend prevents live pre-commit/prek skips"
            );
            assert_eq!(applied.clean_summary.succeeded_count, 2);
            assert!(!prek_cache.exists());
            assert!(!precommit_cache.exists());
            #[cfg(target_os = "linux")]
            if let Ok(trashed) = trash::os_limited::list() {
                let matching: Vec<_> = trashed
                    .into_iter()
                    .filter(|t| matches!(t.name.to_str(), Some("prek" | "pre-commit")))
                    .collect();
                if !matching.is_empty()
                    && let Err(err) = trash::os_limited::purge_all(matching)
                {
                    eprintln!("cleanup trash warning: {err}");
                }
            }
        }
    }

    // Permanent mode via SafetyGuard cleans remaining known tool cache .git checkouts cleanly.
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    for (id, target, root) in [
        ("mac-prek", mac_prek_cache.clone(), mac_caches.clone()),
        ("uv", uv_cache.clone(), xdg_cache.clone()),
        ("pip", pip_cache.clone(), xdg_cache.clone()),
        ("brew", brew_cache.clone(), mac_caches.clone()),
        ("pub", pub_cache.clone(), home.clone()),
    ] {
        let item = make_file_item(id, target.clone(), Some(root), 128);
        let sum = guard
            .execute_clean(
                &[item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .unwrap_or_else(|e| panic!("known tool cache {id} must clean cleanly: {e:?}"));
        assert_eq!(sum.succeeded_count, 1);
        assert!(!target.exists());
    }

    // Direct targeting of `.git` inside prek OR top-level `~/.cache/prek/.git` MUST fail.
    let direct_prek_git = xdg_cache.join("prek/repos/other123/.git");
    std::fs::create_dir_all(&direct_prek_git).expect("mkdir direct prek git");
    let top_prek_git = xdg_cache.join("prek-top-test");
    std::fs::create_dir_all(top_prek_git.join(".git")).expect("mkdir top git");
    assert!(guard.is_protected_path(&direct_prek_git));

    // Real user git repos & unrecognized cache dirs with `.git` or `.ssh` MUST STILL fail.
    let user_repo = home.join("Projects/my-app");
    std::fs::create_dir_all(user_repo.join(".git")).expect("mkdir user repo");
    std::fs::write(user_repo.join(".git/HEAD"), b"ref: refs/heads/main\n")
        .expect("write user HEAD");

    let weird_git_cache = xdg_cache.join("weird-dir");
    std::fs::create_dir_all(weird_git_cache.join(".git")).expect("mkdir weird git");
    std::fs::write(weird_git_cache.join(".git/HEAD"), b"HEAD\n").expect("write weird HEAD");

    let weird_ssh_cache = xdg_cache.join("weird-ssh-dir");
    std::fs::create_dir_all(weird_ssh_cache.join(".ssh")).expect("mkdir weird ssh");
    std::fs::write(weird_ssh_cache.join(".ssh/id_ed25519"), b"PRIVATE").expect("write ssh");

    for (id, path, root) in [
        (
            "direct-prek-git",
            direct_prek_git.clone(),
            xdg_cache.clone(),
        ),
        ("user-repo", user_repo.clone(), home.join("Projects")),
        (
            "weird-git-cache",
            weird_git_cache.clone(),
            xdg_cache.clone(),
        ),
        ("weird-ssh-cache", weird_ssh_cache.clone(), xdg_cache),
    ] {
        let item = make_file_item(id, path.clone(), Some(root), 64);
        let err = guard
            .execute_clean(
                &[item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect_err(
                "real user repo and unrecognized cache protected entries must remain protected",
            );
        assert!(
            matches!(
                err,
                BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
            ),
            "expected ProtectedPath for {id}, got {err:?}"
        );
        assert!(path.exists(), "{id} must remain intact on disk");
    }

    // macOS `/var` -> `/private/var` symlinked home alias still cleans `~/.cache/prek/repos/.../.git`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let real_home = tmp.path().join("private_var_home");
        let alias_home = tmp.path().join("var_home");
        let real_prek = real_home.join(".cache/prek");
        std::fs::create_dir_all(real_prek.join("repos/macvar123/.git")).expect("mkdir real_prek");
        std::fs::write(real_prek.join("repos/macvar123/.git/HEAD"), b"HEAD\n")
            .expect("write real HEAD");
        symlink(&real_home, &alias_home).expect("symlink alias_home");

        let alias_paths = StandardPaths::for_home(alias_home.clone());
        let alias_guard = SafetyGuard::new(&alias_paths, PrivilegeLevel::User);
        let alias_item = make_file_item(
            "alias-prek",
            alias_home.join(".cache/prek"),
            Some(alias_home.join(".cache")),
            64,
        );
        let sum = alias_guard
            .execute_clean(
                &[alias_item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("symlinked home prek cache must clean cleanly");
        assert_eq!(sum.succeeded_count, 1);
        assert!(!real_prek.exists());
    }
}

#[allow(clippy::expect_used)]
#[test]
fn env_template_files_allowed_while_real_env_secrets_remain_protected() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let work_dir = home.join("Scratch/template-app");
    let skill_scripts = work_dir.join(".claude/skills/mcp-management/scripts");
    std::fs::create_dir_all(&skill_scripts).expect("mkdir skill scripts");

    let allowed_templates = [
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.tmpl",
        ".env.tpl",
        ".env.dist",
        ".env.default",
        ".env.defaults",
        ".env.schema",
        ".env.local.example",
        ".env.production.example",
        ".env.staging.sample",
        ".env.dev.template",
        ".ENV.EXAMPLE",
        ".Env.Local.Example",
    ];
    for name in allowed_templates {
        let p = skill_scripts.join(name);
        std::fs::write(&p, b"PLACEHOLDER=changeme\n").expect("write template");
    }

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    for name in allowed_templates {
        let p = skill_scripts.join(name);
        assert!(
            !guard.is_protected_path(&p),
            "non-secret env template `{name}` must NOT be marked protected"
        );
    }

    // Real secret `.env*` files (including compound `.env.example.bak` and nested `.env`) MUST remain protected.
    let protected_env_files = [
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        ".env.staging",
        ".env.secret",
        ".env.secrets",
        ".env.bak",
        ".env.old",
        ".env.example.bak",
        ".env.example.local",
        ".ENV",
        ".Env.Local",
    ];
    for name in protected_env_files {
        assert!(
            guard.is_protected_path(&home.join("Projects/app").join(name)),
            "real env/secret file `{name}` MUST remain strictly protected"
        );
    }
    assert!(
        guard.is_protected_path(&home.join("Projects/app/.env.example/.env")),
        "real `.env` nested under `.env.example/` directory MUST remain protected"
    );

    // Directory containing only `.env*` templates cleans cleanly in Permanent mode.
    let item = make_file_item(
        "env-templates",
        work_dir.clone(),
        Some(home.join("Scratch")),
        512,
    );
    let sum = guard
        .execute_clean(
            &[item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect(
            "directory containing only .env.example/.env.sample/.env.template must clean cleanly",
        );
    assert_eq!(sum.succeeded_count, 1);
    assert!(!work_dir.exists());
}

#[allow(clippy::expect_used)]
#[tokio::test]
async fn apply_smart_care_safe_mixed_batch_isolates_safety_violation_and_completes_valid_items() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_root = home.join(".cache");

    let pid = std::process::id();
    let good_name_1 = format!("smartcare-good-1-{pid}");
    let good_name_2 = format!("smartcare-good-2-{pid}");
    let good_dir_1 = cache_root.join(&good_name_1);
    let good_dir_2 = cache_root.join(&good_name_2);
    let bad_dir = cache_root.join(format!("smartcare-unrecognized-git-{pid}"));

    std::fs::create_dir_all(&good_dir_1).expect("mkdir good1");
    std::fs::create_dir_all(&good_dir_2).expect("mkdir good2");
    std::fs::create_dir_all(bad_dir.join(".git")).expect("mkdir bad git");
    std::fs::write(good_dir_1.join("a.bin"), b"good1").expect("write good1");
    std::fs::write(good_dir_2.join("b.bin"), b"good2").expect("write good2");
    std::fs::write(bad_dir.join(".git/HEAD"), b"ref: refs/heads/main\n").expect("write bad HEAD");

    let profile = fake_user_profile();
    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open_in_memory().expect("db");
    let backend =
        RealCoreBackend::with_context(profile, paths.clone(), BroomieConfig::default(), Some(db))
            .expect("backend")
            .with_process_backends(
                std::sync::Arc::new(MockProcessBackend::default()),
                std::sync::Arc::new(MockProcessBackend::default()),
            );

    let items = vec![
        make_file_item("good-1", good_dir_1.clone(), Some(cache_root.clone()), 5),
        make_file_item("bad-git", bad_dir.clone(), Some(cache_root.clone()), 16),
        make_file_item("good-2", good_dir_2.clone(), Some(cache_root), 5),
    ];

    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    backend
        .execute(
            CoreCommand::ApplySmartCareSafe {
                items,
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("mixed Smart Care batch must emit SmartCareApplied instead of aborting");

    let mut applied = None;
    while let Ok(ev) = rx.try_recv() {
        if let CoreEvent::SmartCareApplied(res) = ev {
            applied = Some(res);
        }
    }
    let applied = applied.expect("SmartCareApplied");
    assert_eq!(applied.clean_summary.outcomes.len(), 3);
    assert_eq!(applied.clean_summary.failed_count, 1);
    assert_eq!(applied.clean_summary.outcomes[1].item_id, "bad-git");
    assert_eq!(applied.clean_summary.outcomes[1].outcome, "Failed");
    assert!(
        applied.clean_summary.outcomes[1]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("protected path")),
        "expected protected path failure reason, got {:?}",
        applied.clean_summary.outcomes[1].error
    );
    assert!(
        bad_dir.join(".git/HEAD").exists(),
        "protected directory must remain untouched"
    );

    if applied.clean_summary.succeeded_count == 2 {
        assert!(!good_dir_1.exists());
        assert!(!good_dir_2.exists());
        #[cfg(target_os = "linux")]
        if let Ok(trashed) = trash::os_limited::list() {
            let matching: Vec<_> = trashed
                .into_iter()
                .filter(|t| {
                    let n = t.name.to_string_lossy();
                    n == good_name_1 || n == good_name_2
                })
                .collect();
            if !matching.is_empty()
                && let Err(err) = trash::os_limited::purge_all(matching)
            {
                eprintln!("cleanup trash warning: {err}");
            }
        }
    }

    let audits = backend
        .storage()
        .expect("storage")
        .list_audit_logs(10)
        .expect("audits");
    assert_eq!(audits.len(), 3);
    assert!(audits.iter().any(|a| {
        a.outcome == "Failed"
            && a.error_msg
                .as_deref()
                .is_some_and(|m| m.contains("protected path"))
    }));
}

#[allow(clippy::expect_used)]
#[tokio::test]
async fn os_user_cache_git_clones_like_helm_clean_via_cleaner_while_real_repos_and_secrets_stay_protected()
 {
    use broomie_core::cleaners::CleanerModule as _;
    use broomie_core::cleaners::ScanContext as CleanerScanContext;
    use broomie_core::cleaners::system::CommonSystemCleaner;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let xdg_cache = home.join(".cache");
    let mac_caches = home.join("Library/Caches");

    // 1. Exact reproduction of Report #3: `$HOME/.cache/helm/plugin/.../*-helm-diff.git`
    //    (both `.git` inside `*-helm-diff.git` and bare `*-helm-diff.git` directory),
    //    plus `~/.cache/helm/plugins/https-github.com-databus23-helm-diff/.git`,
    //    `~/.cache/yay/<pkg>/.git`, arbitrary `~/.cache/custom-cli/repos/dep/.git`,
    //    `~/Library/Caches/com.future.tool/repos/dep/.git`, and `%LOCALAPPDATA%/SomeApp/Cache/repo/.git`.
    let helm_cache = xdg_cache.join("helm");
    let helm_diff_dot_git = helm_cache.join("plugin/v1/1234-helm-diff.git/.git/objects");
    let helm_plugins_git =
        helm_cache.join("plugins/https-github.com-databus23-helm-diff/.git/refs");
    std::fs::create_dir_all(&helm_diff_dot_git).expect("mkdir helm diff git");
    std::fs::create_dir_all(&helm_plugins_git).expect("mkdir helm plugins git");
    std::fs::write(
        helm_cache.join("plugin/v1/1234-helm-diff.git/.git/HEAD"),
        b"ref: refs/heads/main\n",
    )
    .expect("write helm diff HEAD");
    std::fs::write(
        helm_cache.join("plugins/https-github.com-databus23-helm-diff/.git/HEAD"),
        b"HEAD\n",
    )
    .expect("write helm plugins HEAD");
    std::fs::write(
        helm_cache.join("plugin/v1/bare-helm-diff.git/HEAD"),
        b"ref: refs/heads/main\n",
    )
    .or_else(|_| {
        std::fs::create_dir_all(helm_cache.join("plugin/v1/bare-helm-diff.git"))?;
        std::fs::write(
            helm_cache.join("plugin/v1/bare-helm-diff.git/HEAD"),
            b"ref: refs/heads/main\n",
        )
    })
    .expect("write bare helm-diff");

    let yay_cache = xdg_cache.join("yay");
    std::fs::create_dir_all(yay_cache.join("argagg/.git")).expect("mkdir yay git");
    std::fs::write(yay_cache.join("argagg/.git/HEAD"), b"HEAD\n").expect("write yay HEAD");

    let arbitrary_tool_cache = xdg_cache.join("some-future-tool");
    std::fs::create_dir_all(arbitrary_tool_cache.join("repos/clone/.git"))
        .expect("mkdir future tool git");
    std::fs::write(
        arbitrary_tool_cache.join("repos/clone/.git/HEAD"),
        b"HEAD\n",
    )
    .expect("write future HEAD");

    let mac_future_cache = mac_caches.join("com.future.tool");
    std::fs::create_dir_all(mac_future_cache.join("repos/dep/.git")).expect("mkdir mac future git");
    std::fs::write(mac_future_cache.join("repos/dep/.git/HEAD"), b"HEAD\n")
        .expect("write mac future HEAD");

    let win_local_cache = home.join("AppData/Local/SomeTool/Cache");
    std::fs::create_dir_all(win_local_cache.join("repo/.git")).expect("mkdir win local cache git");
    std::fs::write(win_local_cache.join("repo/.git/HEAD"), b"HEAD\n").expect("write win HEAD");

    // 2. Custom non-`.cache` XDG_CACHE_HOME root (`paths.cache_dir = <custom>/broomie`).
    let custom_xdg = tmp.path().join("custom_xdg_cache");
    let custom_helm = custom_xdg.join("helm");
    std::fs::create_dir_all(custom_helm.join("plugins/diff/.git")).expect("mkdir custom helm");
    std::fs::write(custom_helm.join("plugins/diff/.git/HEAD"), b"HEAD\n")
        .expect("write custom helm HEAD");
    let custom_top_repo = custom_xdg.join("my-top-repo");
    std::fs::create_dir_all(custom_top_repo.join(".git")).expect("mkdir custom top repo");
    std::fs::write(custom_top_repo.join(".git/HEAD"), b"HEAD\n").expect("write custom top HEAD");

    let mut custom_paths = StandardPaths::for_home(home.clone());
    custom_paths.cache_dir = custom_xdg.join("broomie");
    let custom_guard = SafetyGuard::new(&custom_paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    let custom_helm_sum = custom_guard
        .execute_clean(
            &[make_file_item(
                "custom-helm",
                custom_helm.clone(),
                Some(custom_xdg.clone()),
                64,
            )],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("custom XDG_CACHE_HOME helm plugin cache must clean cleanly");
    assert_eq!(custom_helm_sum.succeeded_count, 1);
    assert!(!custom_helm.exists());

    let custom_top_err = custom_guard
        .execute_clean(
            &[make_file_item(
                "custom-top",
                custom_top_repo.clone(),
                Some(custom_xdg),
                64,
            )],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect_err("top-level repo directly inside XDG_CACHE_HOME must remain protected");
    assert!(matches!(
        custom_top_err,
        BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
    ));
    assert!(custom_top_repo.exists());

    // 3. Real end-to-end Cleaner -> CleanItems flow for `~/.cache/helm` + mixed batch resilience.
    let profile = fake_user_profile();
    let paths = StandardPaths::for_home(home.clone());
    let scan_ctx = CleanerScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let common_items = CommonSystemCleaner
        .scan(&scan_ctx, &CancellationToken::new())
        .await
        .expect("CommonSystemCleaner scan");
    let helm_item = common_items
        .into_iter()
        .find(|i| i.path == helm_cache)
        .expect("CommonSystemCleaner must discover ~/.cache/helm");

    // Seed a cache dir with a secret `.env` and an outside user repo `.git` to verify strict protection.
    let tainted_cache = xdg_cache.join("helm-with-secret");
    std::fs::create_dir_all(tainted_cache.join("plugins/diff")).expect("mkdir tainted");
    std::fs::write(tainted_cache.join("plugins/diff/.env"), b"SECRET=1\n").expect("write secret");

    let user_repo = home.join("Projects/authoritative-repo");
    std::fs::create_dir_all(user_repo.join(".git")).expect("mkdir user repo");
    std::fs::write(user_repo.join(".git/HEAD"), b"HEAD\n").expect("write user HEAD");

    let db = StorageDb::open_in_memory().expect("db");
    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    let backend = RealCoreBackend::with_context(profile, paths, cfg, Some(db))
        .expect("backend")
        .with_process_backends(
            std::sync::Arc::new(MockProcessBackend::default()),
            std::sync::Arc::new(MockProcessBackend::default()),
        );

    // Mixed `Cleaner -> CleanItems` batch: `helm_item` and `some-future-tool` succeed, while
    // `tainted_cache` (with `.env`) and `user_repo` (outside cache) fail per-item without
    // aborting valid items!
    let mixed_items = vec![
        helm_item,
        make_file_item(
            "tainted-secret",
            tainted_cache.clone(),
            Some(xdg_cache.clone()),
            32,
        ),
        make_file_item(
            "future-tool",
            arbitrary_tool_cache.clone(),
            Some(xdg_cache.clone()),
            32,
        ),
        make_file_item(
            "user-repo",
            user_repo.clone(),
            Some(home.join("Projects")),
            32,
        ),
    ];

    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    backend
        .execute(
            CoreCommand::CleanItems {
                items: mixed_items,
                mode: DeletionMode::Permanent,
                allow_active: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("mixed CleanItems batch must emit CleanCompleted instead of aborting");

    let mut summary = None;
    while let Ok(ev) = rx.try_recv() {
        if let CoreEvent::CleanCompleted(s) = ev {
            summary = Some(s);
        }
    }
    let summary = summary.expect("CleanCompleted");
    assert_eq!(summary.succeeded_count, 2);
    assert_eq!(summary.failed_count, 2);
    assert!(!helm_cache.exists());
    assert!(!arbitrary_tool_cache.exists());
    assert!(tainted_cache.join("plugins/diff/.env").exists());
    assert!(user_repo.join(".git/HEAD").exists());

    // Remaining OS tool caches (`yay`, `mac_future_cache`, `win_local_cache`) clean via SafetyGuard.
    let guard = custom_guard;
    for (id, target, root) in [
        ("yay", yay_cache.clone(), xdg_cache),
        ("mac-future", mac_future_cache.clone(), mac_caches),
        (
            "win-cache",
            win_local_cache.clone(),
            home.join("AppData/Local/SomeTool"),
        ),
    ] {
        let sum = guard
            .execute_clean(
                &[make_file_item(id, target.clone(), Some(root), 32)],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .unwrap_or_else(|e| panic!("cache {id} must clean cleanly: {e:?}"));
        assert_eq!(sum.succeeded_count, 1);
        assert!(!target.exists());
    }
}

#[test]
fn safety_guard_allows_root_scoped_nx_env_and_spm_index_build_git_while_blocking_unsafely_rooted_or_atomic_violations()
 {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory().expect("db");

    // 1. Reproduce reported macOS v0.9.0 `dev.projects` failures (Permanent & Trash):
    //    - vtalent-nestjs-monorepo/.nx/cache/.../dist/apps/vtalent-api/.env
    //    - renovisor-nestjs-monorepo/.nx/cache/.../dist/apps/renovisor-api/.env
    //    - bino-api-client/.build/index-build/checkouts/Alamofire/.git
    for (id, rel_env) in [
        ("vtalent-nx", "vtalent-nestjs-monorepo/.nx/cache"),
        ("renovisor-nx", "renovisor-nestjs-monorepo/.nx/cache"),
    ] {
        let nx_root = home.join("Projects").join(rel_env);
        let proj_root = nx_root.parent().and_then(Path::parent).expect("proj");
        let dist_env = nx_root.join(format!("hash123/dist/apps/{id}-api/.env"));
        std::fs::create_dir_all(dist_env.parent().expect("parent")).expect("mkdir nx");
        std::fs::write(&dist_env, b"NODE_ENV=production\n").expect("write dist env");

        let sum = guard
            .execute_clean(
                &[make_file_item(
                    id,
                    nx_root.clone(),
                    Some(proj_root.to_path_buf()),
                    128,
                )],
                DeletionMode::Permanent,
                false,
                &inspector,
                Some(&db),
                &CancellationToken::new(),
            )
            .unwrap_or_else(|e| panic!("{id} .nx/cache clean must succeed: {e:?}"));
        assert_eq!(sum.succeeded_count, 1);
        assert!(!nx_root.exists());
    }

    let bino_proj = home.join("Projects/bino-api-client");
    let bino_build = bino_proj.join(".build");
    let index_git = bino_build.join("index-build/checkouts/Alamofire/.git/HEAD");
    std::fs::create_dir_all(index_git.parent().expect("parent")).expect("mkdir bino git");
    std::fs::write(&index_git, b"ref: refs/heads/main\n").expect("write HEAD");
    let bino_sum = guard
        .execute_clean(
            &[make_file_item(
                "bino-spm",
                bino_build.clone(),
                Some(bino_proj),
                256,
            )],
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("SwiftPM .build/index-build/checkouts/<dep>/.git must clean cleanly");
    assert_eq!(bino_sum.succeeded_count, 1);
    assert!(!bino_build.exists());

    // 2. `.moon/cache`, `.next/standalone`, `.turbo/cache`, `~/.cache/nx` exempt build `.env`,
    //    whereas cleaning parent project root containing `.nx/cache/.../.env` MUST FAIL.
    for (id, root, target, env_rel) in [
        (
            "moon",
            home.join("Projects/moon-app"),
            home.join("Projects/moon-app/.moon/cache"),
            "task1/app/.env.local",
        ),
        (
            "next-standalone",
            home.join("Projects/next-app"),
            home.join("Projects/next-app/.next/standalone"),
            "apps/web/.env",
        ),
        (
            "next-root",
            home.join("Projects/next-whole"),
            home.join("Projects/next-whole/.next"),
            "standalone/apps/web/.env",
        ),
        (
            "turbo",
            home.join("Projects/turbo-app"),
            home.join("Projects/turbo-app/.turbo/cache"),
            "abc123/dist/.env",
        ),
        (
            "xdg-nx",
            home.join(".cache"),
            home.join(".cache/nx"),
            "deadbeef/dist/api/.env",
        ),
    ] {
        let env_file = target.join(env_rel);
        std::fs::create_dir_all(env_file.parent().expect("parent")).expect("mkdir cache env");
        std::fs::write(&env_file, b"K=V\n").expect("write env");
        let sum = guard
            .execute_clean(
                &[make_file_item(id, target.clone(), Some(root), 64)],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .unwrap_or_else(|e| panic!("build cache {id} must succeed: {e:?}"));
        assert_eq!(sum.succeeded_count, 1);
        assert!(!target.exists());
    }

    let proj_with_nx = home.join("Projects/parent-scoped-proj");
    let proj_nx_env = proj_with_nx.join(".nx/cache/h1/dist/.env");
    std::fs::create_dir_all(proj_nx_env.parent().expect("parent")).expect("mkdir proj nx");
    std::fs::write(&proj_nx_env, b"SECRET=keep\n").expect("write proj nx env");
    let proj_err = guard
        .execute_clean(
            &[make_file_item(
                "parent-proj",
                proj_with_nx.clone(),
                Some(home.join("Projects")),
                64,
            )],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect_err("non-cache parent project root must NOT gain .nx/cache descendant exemptions");
    assert!(matches!(
        proj_err,
        BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
    ));
    assert!(proj_nx_env.exists());

    // `.next/.env` directly inside `<proj>/.next` (not under `standalone`) must STILL fail!
    let next_shallow_root = home.join("Projects/next-shallow/.next");
    let next_shallow_env = next_shallow_root.join(".env");
    std::fs::create_dir_all(&next_shallow_root).expect("mkdir next shallow");
    std::fs::write(&next_shallow_env, b"SECRET=keep\n").expect("write next shallow .env");
    let next_shallow_err = guard
        .execute_clean(
            &[make_file_item(
                "next-shallow",
                next_shallow_root,
                Some(home.join("Projects/next-shallow")),
                64,
            )],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect_err("<proj>/.next/.env outside standalone must remain protected");
    assert!(matches!(
        next_shallow_err,
        BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
    ));
    assert!(next_shallow_env.exists());

    // 3. Symlink leaf named `.env` inside `.nx/cache` must still be rejected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_nx = home.join("Projects/sym-nx/.nx/cache");
        let benign = sym_nx.join("a/dist/real.txt");
        let outside_env = home.join("Projects/real.env");
        std::fs::create_dir_all(benign.parent().expect("parent")).expect("mkdir sym nx");
        std::fs::write(&benign, b"safe").expect("write safe");
        std::fs::write(&outside_env, b"OUTSIDE=secret\n").expect("write outside env");
        symlink(&outside_env, sym_nx.join("a/dist/.env")).expect("symlink .env");

        let sym_err = guard
            .execute_clean(
                &[make_file_item(
                    "sym-nx",
                    sym_nx.clone(),
                    Some(home.join("Projects/sym-nx")),
                    64,
                )],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect_err(
                "symlink .env inside .nx/cache must fail atomically before deleting siblings",
            );
        assert!(matches!(
            sym_err,
            BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
        ));
        assert!(outside_env.exists());
        assert!(
            benign.exists(),
            "Permanent pre-validation must keep sibling files intact when protected entry is present"
        );
    }

    // 4. Atomic Permanent pre-validation across any protected entry: even if earlier files
    //    sort first alphabetically, pre-validation must prevent partial deletion.
    let partial_guard_cache = home.join("Projects/atomic-test/.nx/cache");
    let first_file = partial_guard_cache.join("000_first_artifact.bin");
    let protected_ssh = partial_guard_cache.join("zzz_hidden/.ssh/id_ed25519");
    std::fs::create_dir_all(protected_ssh.parent().expect("parent")).expect("mkdir ssh");
    std::fs::write(&first_file, b"artifact").expect("write artifact");
    std::fs::write(&protected_ssh, b"SSH-KEY").expect("write ssh");
    for mode in [
        DeletionMode::Trash,
        DeletionMode::Permanent,
        DeletionMode::Shred,
    ] {
        let atomic_err = guard
            .execute_clean(
                &[make_file_item(
                    "atomic-nx",
                    partial_guard_cache.clone(),
                    Some(home.join("Projects/atomic-test")),
                    128,
                )],
                mode,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect_err(".ssh inside .nx/cache must fail in all modes before partial deletion");
        assert!(matches!(
            atomic_err,
            BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
        ));
        assert!(
            first_file.exists(),
            "atomic pre-validation in {mode:?} must keep {first_file:?} intact when .ssh exists"
        );
        assert!(protected_ssh.exists());
    }
}

#[tokio::test]
async fn preclean_blocker_inspection_live_safety_guard_and_safe_quit_flow() {
    use std::time::Duration;

    fn mk_proc(
        pid: u32,
        ppid: Option<u32>,
        name: &str,
        start_time_secs: u64,
        exe: Option<&str>,
    ) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            pgid: Some(pid),
            name: name.to_string(),
            cmd: vec![exe.unwrap_or(name).to_string()],
            exe: exe.map(PathBuf::from),
            cwd: Some(PathBuf::from("/tmp")),
            status: ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs,
            run_time_secs: 5,
            listening_ports: Vec::new(),
        }
    }

    // 1. Outermost macOS .app bundle name extraction ignores inner helper .app wrappers.
    assert_eq!(
        extract_macos_app_bundle_name(
            Some(Path::new(
                "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
            )),
            &[],
        ),
        Some("Google Chrome".to_string())
    );
    assert_eq!(
        extract_macos_app_bundle_name(Some(Path::new("/usr/local/bin/opencode")), &[]),
        None
    );

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home-user");
    let opencode_cache = home.join(".cache/opencode");
    let chrome_cache = home.join("Library/Caches/Google/Chrome");
    let zsh_cache = home.join(".cache/shell-test");
    std::fs::create_dir_all(&opencode_cache).expect("mkdir opencode");
    std::fs::create_dir_all(&chrome_cache).expect("mkdir chrome");
    std::fs::create_dir_all(&zsh_cache).expect("mkdir zsh_cache");
    std::fs::write(opencode_cache.join("snap.bin"), b"1234").expect("write");
    std::fs::write(chrome_cache.join("data.bin"), b"5678").expect("write");
    std::fs::write(zsh_cache.join("z.bin"), b"9").expect("write");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    // 2. Post-scan process launch detection via `guard_process_names` even when `active_pids` was empty at scan time.
    let mut opencode_item = make_file_item(
        "agent.opencode",
        opencode_cache.clone(),
        opencode_cache.parent().map(Path::to_path_buf),
        1024,
    );
    opencode_item.cleaner_id = "rule:agent.opencode".to_string();
    opencode_item.label = "OpenCode Cache".to_string();
    opencode_item.guard_process_names = vec!["opencode".to_string()];
    opencode_item.guard_app_label = Some("OpenCode".to_string());

    let mut chrome_item = make_file_item(
        "rule:browser.chrome",
        chrome_cache.clone(),
        chrome_cache.parent().map(Path::to_path_buf),
        4096,
    );
    chrome_item.guard_process_names = vec![
        "chrome".to_string(),
        "Google Chrome".to_string(),
        "Google Chrome Helper".to_string(),
    ];
    chrome_item.guard_app_label = Some("Google Chrome".to_string());

    let mut ancestor_item = make_file_item(
        "rule:ancestor",
        zsh_cache.clone(),
        zsh_cache.parent().map(Path::to_path_buf),
        64,
    );
    ancestor_item.guard_process_names = vec!["zsh".to_string()];
    ancestor_item.guard_app_label = Some("Zsh".to_string());

    let backend_with_live = MockProcessBackend::new(
        vec![
            mk_proc(1, None, "launchd", 1, None),
            mk_proc(100, Some(1), "zsh", 10, Some("/bin/zsh")),
            mk_proc(200, Some(100), "broomie", 20, Some("/usr/bin/broomie")),
            mk_proc(
                501,
                Some(1),
                "Google Chrome",
                100,
                Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            ),
            mk_proc(
                502,
                Some(501),
                "Google Chrome Helper",
                101,
                Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome Helper"),
            ),
            mk_proc(
                601,
                Some(1),
                "opencode",
                150,
                Some("/usr/local/bin/opencode"),
            ),
        ],
        200,
    )
    .with_stubborn_pids(vec![601]);

    // SafetyGuard catches `opencode` even though `opencode_item.active_pids` was empty!
    let active_err = guard
        .check_active_process(&opencode_item, &backend_with_live, false)
        .expect_err("post-scan running guard_process_names must block clean");
    assert!(matches!(
        active_err,
        SafetyError::ActiveProcess { ref pids, .. } if pids == &vec![601]
    ));

    // 3. inspect_active_clean_blockers groups multi-PID `.app` bundle, CLI tool, and marks ancestor non-terminable.
    let items = vec![
        opencode_item.clone(),
        chrome_item.clone(),
        ancestor_item.clone(),
    ];
    let report = inspect_active_clean_blockers(&items, &backend_with_live);
    assert!(report.probe_error.is_none());
    assert_eq!(report.affected_item_ids.len(), 3);

    let chrome_group = report
        .groups
        .iter()
        .find(|g| g.display_name == "Google Chrome")
        .expect("chrome group");
    assert_eq!(chrome_group.kind, BlockingProcessKind::GuiApp);
    assert!(chrome_group.terminable);
    assert_eq!(chrome_group.processes.len(), 2);
    assert_eq!(chrome_group.total_affected_bytes, 4096);

    let opencode_group = report
        .groups
        .iter()
        .find(|g| g.display_name == "OpenCode")
        .expect("opencode group");
    assert_eq!(opencode_group.kind, BlockingProcessKind::CliOrBackground);
    assert!(opencode_group.terminable);
    assert_eq!(opencode_group.total_affected_bytes, 1024);

    let zsh_group = report
        .groups
        .iter()
        .find(|g| g.group_key.starts_with("protected:"))
        .expect("protected ancestor group");
    assert_eq!(zsh_group.kind, BlockingProcessKind::ProtectedAncestor);
    assert!(!zsh_group.terminable);

    // 4. quit_blocking_processes rejects PID reuse before signaling, skips protected ancestors even on force=true.
    let mismatch_report = quit_blocking_processes(
        &[
            QuitProcessTarget {
                pid: 601,
                name: "opencode".to_string(),
                start_time_secs: 999, // mismatch vs 150!
            },
            QuitProcessTarget {
                pid: 100,
                name: "zsh".to_string(),
                start_time_secs: 10,
            },
        ],
        true,
        Duration::from_millis(20),
        &backend_with_live,
        &backend_with_live,
    )
    .await;
    assert_eq!(mismatch_report.skipped_protected, vec![100]);
    assert_eq!(mismatch_report.failed.len(), 1);
    assert_eq!(mismatch_report.failed[0].0, 601);
    assert!(
        backend_with_live.recorded_signals().is_empty(),
        "PID reuse and protected ancestor must never emit any OS signal"
    );

    // 5. Graceful quit kills Chrome (501, 502) and leaves stubborn OpenCode (601) in `still_running`;
    //    then force=true sends SigKill and terminates 601 cleanly.
    let targets = vec![
        QuitProcessTarget {
            pid: 501,
            name: "Google Chrome".to_string(),
            start_time_secs: 100,
        },
        QuitProcessTarget {
            pid: 502,
            name: "Google Chrome Helper".to_string(),
            start_time_secs: 101,
        },
        QuitProcessTarget {
            pid: 601,
            name: "opencode".to_string(),
            start_time_secs: 150,
        },
    ];
    let graceful = quit_blocking_processes(
        &targets,
        false,
        Duration::from_millis(30),
        &backend_with_live,
        &backend_with_live,
    )
    .await;
    #[cfg(not(target_os = "windows"))]
    {
        assert_eq!(graceful.terminated_pids, vec![501, 502]);
        assert_eq!(graceful.still_running.len(), 1);
        assert_eq!(graceful.still_running[0].pid, 601);
    }
    #[cfg(target_os = "windows")]
    {
        // Windows never falls back to TerminateProcess when force == false.
        assert!(graceful.terminated_pids.is_empty());
        assert_eq!(graceful.still_running.len(), 3);
    }

    let forced = quit_blocking_processes(
        &[QuitProcessTarget {
            pid: 601,
            name: "opencode".to_string(),
            start_time_secs: 150,
        }],
        true,
        Duration::from_millis(30),
        &backend_with_live,
        &backend_with_live,
    )
    .await;
    assert_eq!(forced.terminated_pids, vec![601]);
    assert!(forced.still_running.is_empty());
    assert!(
        backend_with_live
            .recorded_signals()
            .contains(&RecordedSignal::Pid {
                pid: 601,
                signal: SignalKind::SigKill,
            })
    );

    // Verify `opencode_item` now passes `check_active_process` after `opencode` exited!
    guard
        .check_active_process(&opencode_item, &backend_with_live, false)
        .expect("after process exit, SafetyGuard must allow clean");

    // 6. RealCoreBackend::execute handles both commands end-to-end and daemon allowlists InspectActiveCleanBlockers only.
    assert!(broomie_core::daemon::server::is_background_job_allowed(
        &CoreCommand::InspectActiveCleanBlockers { items: Vec::new() }
    ));
    assert!(!broomie_core::daemon::server::is_background_job_allowed(
        &CoreCommand::QuitBlockingProcesses {
            targets: Vec::new(),
            force: false,
        }
    ));

    let backend =
        RealCoreBackend::with_context(fake_user_profile(), paths, BroomieConfig::default(), None)
            .expect("real backend")
            .with_process_backends(
                std::sync::Arc::new(MockProcessBackend::default()),
                std::sync::Arc::new(MockProcessBackend::default()),
            );
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(4);
    backend
        .execute(
            CoreCommand::InspectActiveCleanBlockers {
                items: vec![opencode_item],
            },
            ev_tx,
            CancellationToken::new(),
        )
        .await
        .expect("inspect clean blockers cmd");
    let ev = ev_rx.recv().await.expect("ActiveCleanBlockers event");
    assert!(matches!(ev, CoreEvent::ActiveCleanBlockers(_)));
}

#[cfg(unix)]
#[test]
fn safety_guard_50k_file_deletion_achieves_at_least_5x_speedup_vs_canonicalize_double_walk() {
    fn create_50k_tree(root: &Path) {
        std::fs::create_dir_all(root).expect("mkdir root");
        // 500 subdirs x 100 files = 50,000 files
        for d in 0..500usize {
            let sub = root.join(format!("bucket_{d:03}/nested/deep"));
            std::fs::create_dir_all(&sub).expect("mkdir sub");
            for f in 0..100usize {
                let p = sub.join(format!("artifact_{f:02}.bin"));
                std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(p)
                    .expect("create bench file");
            }
        }
    }

    fn baseline_double_walk_canonicalize_delete(guard: &SafetyGuard, dir: &Path) {
        fn prevalidate_pass(guard: &SafetyGuard, dir: &Path) {
            for entry in std::fs::read_dir(dir).expect("read_dir") {
                let entry = entry.expect("dir entry");
                let child = entry.path();
                assert!(
                    !guard.is_protected_path(&child),
                    "unexpected protected path"
                );
                let meta = std::fs::symlink_metadata(&child).expect("symlink_metadata");
                let _canon = std::fs::canonicalize(&child).expect("per-child canonicalize");
                if meta.file_type().is_dir() {
                    prevalidate_pass(guard, &child);
                }
            }
        }

        fn remove_pass(guard: &SafetyGuard, dir: &Path) {
            for entry in std::fs::read_dir(dir).expect("read_dir") {
                let entry = entry.expect("dir entry");
                let child = entry.path();
                assert!(
                    !guard.is_protected_path(&child),
                    "unexpected protected path"
                );
                let meta = std::fs::symlink_metadata(&child).expect("symlink_metadata");
                let _canon = std::fs::canonicalize(&child).expect("per-child canonicalize");
                if meta.file_type().is_dir() {
                    remove_pass(guard, &child);
                    std::fs::remove_dir(&child).expect("remove_dir");
                } else {
                    std::fs::remove_file(&child).expect("remove_file");
                }
            }
        }

        prevalidate_pass(guard, dir);
        remove_pass(guard, dir);
        std::fs::remove_dir(dir).expect("remove root dir");
    }

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_root = home.join(".cache");
    std::fs::create_dir_all(&cache_root).expect("mkdir cache");
    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    let baseline_dir = cache_root.join("bench_baseline_50k");
    let fast_dir = cache_root.join("bench_fast_50k");
    create_50k_tree(&baseline_dir);
    create_50k_tree(&fast_dir);

    let t0 = std::time::Instant::now();
    baseline_double_walk_canonicalize_delete(&guard, &baseline_dir);
    let baseline_elapsed = t0.elapsed();
    assert!(!baseline_dir.exists());

    let item = make_file_item("bench-fast-50k", fast_dir.clone(), Some(cache_root), 50_000);
    let t1 = std::time::Instant::now();
    let summary = guard
        .execute_clean(
            &[item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("SafetyGuard 50k permanent delete");
    let fast_elapsed = t1.elapsed();
    assert_eq!(summary.succeeded_count, 1);
    assert!(!fast_dir.exists());

    let speedup = baseline_elapsed.as_secs_f64() / fast_elapsed.as_secs_f64().max(1e-9);
    eprintln!(
        "[safety_50k_bench] baseline={baseline_elapsed:?}, fast={fast_elapsed:?}, speedup={speedup:.2}x"
    );
    #[cfg(not(debug_assertions))]
    assert!(
        speedup >= 5.0,
        "expected >= 5.0x speedup over per-child canonicalize + double-walk baseline; baseline={baseline_elapsed:?}, fast={fast_elapsed:?}, speedup={speedup:.2}x"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn smart_care_and_safety_guard_clean_codex_tmp_arg0_symlinks_safely_and_respect_active_lock()
{
    use std::os::unix::fs::symlink;

    use broomie_core::cleaners::{
        agent_storage_to_clean_items_with_inspector, scan_agent_storage_with_inspector,
    };

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let ssh_dir = home.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("mkdir .ssh");
    let ssh_key = ssh_dir.join("id_ed25519");
    std::fs::write(&ssh_key, b"KEEP-SSH-KEY").expect("write ssh key");

    let codex_arg0_dir = home.join(".codex/tmp/arg0-linux/codex-arg0MoHciy");
    std::fs::create_dir_all(&codex_arg0_dir).expect("mkdir codex arg0");
    let lock_path = codex_arg0_dir.join(".lock");
    std::fs::write(&lock_path, b"").expect("write lock");

    let sys_target = ["/usr/bin/env", "/bin/sh"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.exists())
        .expect("unix host must have /usr/bin/env or /bin/sh")
        .to_path_buf();
    let sys_target_bytes = std::fs::read(&sys_target).expect("read system binary");

    for name in ["apply_patch", "applypatch", "codex-linux-sandbox"] {
        symlink(&sys_target, codex_arg0_dir.join(name)).expect("symlink codex arg0 shim");
    }

    let paths = StandardPaths::for_home(home.clone());
    let profile = fake_user_profile();
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    // 1. When `.lock` is actively locked, AgentStorageCleaner marks ~/.codex/tmp as active so
    //    Smart Care skips it safely without deleting an in-use arg0 shim directory.
    let active_lock = std::fs::File::open(&lock_path).expect("open lock");
    active_lock.lock().expect("acquire exclusive lock");
    let locked_report = scan_agent_storage_with_inspector(&paths, &inspector, &cancel);
    let locked_items = agent_storage_to_clean_items_with_inspector(&locked_report, &inspector);
    let locked_codex_tmp = locked_items
        .iter()
        .find(|i| i.path == home.join(".codex/tmp"))
        .expect("codex tmp item while locked");
    assert!(!locked_codex_tmp.selected_by_default);
    assert!(matches!(
        locked_codex_tmp.activity,
        Some(ProjectActivityStatus::Active { .. })
    ));
    let (safe_when_locked, _) =
        broomie_core::filter_smart_care_safe_items(std::slice::from_ref(locked_codex_tmp));
    assert!(
        safe_when_locked.is_empty(),
        "locked ~/.codex/tmp must be excluded from Smart Care safe items"
    );
    drop(active_lock);

    // 2. Once unlocked (Codex exited leaving stale ~/.codex/tmp/arg0-*), Smart Care ApplySmartCareSafe
    //    and Permanent/Shred cleanups must succeed without `protected entry encountered during cleanup`,
    //    and MUST NEVER modify or delete the symlink target under /usr/bin or /bin.
    let db = StorageDb::open_in_memory().expect("db");
    let backend =
        RealCoreBackend::with_context(profile, paths.clone(), BroomieConfig::default(), Some(db))
            .expect("backend");
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    backend
        .execute(
            CoreCommand::ApplySmartCareSafe {
                items: vec![{
                    let report = scan_agent_storage_with_inspector(&paths, &inspector, &cancel);
                    agent_storage_to_clean_items_with_inspector(&report, &inspector)
                        .into_iter()
                        .find(|i| i.path == home.join(".codex/tmp"))
                        .expect("codex tmp item when unlocked")
                }],
                dry_run: false,
            },
            tx,
            cancel.clone(),
        )
        .await
        .expect("ApplySmartCareSafe must clean stale ~/.codex/tmp without safety violation");

    let mut applied = None;
    while let Some(ev) = rx.recv().await {
        if let CoreEvent::SmartCareApplied(res) = ev {
            applied = Some(res);
            break;
        }
    }
    let applied = applied.expect("SmartCareApplied event");
    assert_eq!(applied.clean_summary.failed_count, 0);
    if applied.clean_summary.succeeded_count == 1 {
        assert!(!home.join(".codex/tmp").exists());
        #[cfg(target_os = "linux")]
        if let Ok(items) = trash::os_limited::list() {
            let matching: Vec<_> = items
                .into_iter()
                .filter(|t| t.original_path() == home.join(".codex/tmp"))
                .collect();
            if !matching.is_empty()
                && let Err(err) = trash::os_limited::purge_all(matching)
            {
                eprintln!("cleanup trash warning: {err}");
            }
        }
    }

    // Also test Permanent and Shred directly via SafetyGuard.
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    for (idx, mode) in [DeletionMode::Permanent, DeletionMode::Shred]
        .into_iter()
        .enumerate()
    {
        let shim_dir = home.join(format!(".codex/tmp/arg0-linux/codex-arg0mode{idx}"));
        std::fs::create_dir_all(&shim_dir).expect("mkdir shim_dir");
        std::fs::write(shim_dir.join(".lock"), b"").expect("write lock");
        symlink(&sys_target, shim_dir.join("apply_patch")).expect("symlink apply_patch");

        let item = make_file_item(
            &format!("codex-tmp-{idx}"),
            home.join(".codex/tmp"),
            Some(home.join(".codex")),
            128,
        );
        let summary = guard
            .execute_clean(&[item], mode, false, &inspector, None, &cancel)
            .unwrap_or_else(|e| panic!("SafetyGuard {mode:?} failed on codex tmp symlink: {e:?}"));
        assert_eq!(summary.succeeded_count, 1);
        assert!(!home.join(".codex/tmp").exists());
    }

    // Security invariants preserved:
    // (a) Target executable in /usr/bin or /bin was NEVER deleted or modified.
    assert_eq!(
        std::fs::read(&sys_target).expect("read system binary"),
        sys_target_bytes
    );

    // (b) Nested symlink to a system directory (/usr) or sensitive file (/etc/passwd, ~/.ssh) is STILL rejected.
    for (idx, bad_target) in [
        Path::new("/usr"),
        Path::new("/etc/passwd"),
        ssh_key.as_path(),
    ]
    .into_iter()
    .enumerate()
    {
        let bad_dir = home.join(format!(".cache/bad-nested-{idx}"));
        std::fs::create_dir_all(&bad_dir).expect("mkdir bad_dir");
        symlink(bad_target, bad_dir.join("bad_link")).expect("symlink bad_target");
        let err = guard
            .execute_clean(
                &[make_file_item(
                    &format!("bad-{idx}"),
                    bad_dir,
                    Some(home.join(".cache")),
                    16,
                )],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &cancel,
            )
            .expect_err("nested symlink to system dir, /etc/passwd, or ~/.ssh must remain blocked");
        assert!(matches!(
            err,
            BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
        ));
    }
    assert!(ssh_key.exists());
}

#[test]
fn safety_guard_skips_actively_modified_directory_on_persistent_directory_not_empty() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tracing_subscriber::layer::SubscriberExt;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_root = home.join(".cache");
    let target_dir = cache_root.join("target/debug/incremental/broomie_gui-active");
    std::fs::create_dir_all(&target_dir).expect("mkdir target_dir");
    std::fs::write(target_dir.join("seed.bin"), b"seed").expect("write seed");

    let stop = Arc::new(AtomicBool::new(false));
    let stop_writer = Arc::clone(&stop);
    let writer_dir = target_dir.clone();
    let writer = std::thread::spawn(move || {
        let mut seq = 0u64;
        while !stop_writer.load(Ordering::Relaxed) {
            let p = writer_dir.join(format!("concurrent_{seq}.tmp"));
            if let Err(err) = std::fs::write(&p, b"busy") {
                eprintln!("writer probe error (expected if directory removed): {err}");
            }
            seq += 1;
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    });

    // Give the writer thread a head start so it creates entries mid-clean.
    std::thread::sleep(std::time::Duration::from_millis(5));

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let diag_store = Arc::new(broomie_core::DiagnosticLogStore::new(32));
    let subscriber = tracing_subscriber::registry().with(
        broomie_core::TracingDiagnosticLayer::with_store(Arc::clone(&diag_store)),
    );

    let summary = tracing::subscriber::with_default(subscriber, || {
        guard.execute_clean(
            &[make_file_item(
                "active-incremental",
                target_dir.clone(),
                Some(cache_root),
                64,
            )],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
    })
    .expect("DirectoryNotEmpty from active concurrent writer must skip cleanly, not error");

    stop.store(true, Ordering::Relaxed);
    writer.join().expect("join writer");

    assert_eq!(summary.failed_count, 0);
    assert_eq!(summary.skipped_count + summary.succeeded_count, 1);
    assert!(
        diag_store.snapshot().is_empty(),
        "DirectoryNotEmpty skip must not emit noisy WARN/ERROR diagnostics: {:?}",
        diag_store.snapshot()
    );
}

#[test]
fn safety_guard_removes_directory_with_hidden_dotfiles_and_transient_writer() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_root = home.join(".cache");
    let target_dir = cache_root.join("target/debug/incremental/broomie_gui-hidden");
    let nested_hidden = target_dir.join(".fingerprint/sub");
    std::fs::create_dir_all(&nested_hidden).expect("mkdir nested_hidden");
    std::fs::write(target_dir.join(".rustc_info.json"), b"{}").expect("write .rustc_info.json");
    std::fs::write(nested_hidden.join(".lock"), b"0").expect("write .lock");

    // Brief concurrent writer that stops within ~15ms so DirectoryNotEmpty retry succeeds.
    let writer_dir = target_dir.clone();
    let writer = std::thread::spawn(move || {
        for seq in 0..8u64 {
            drop(std::fs::write(writer_dir.join(format!(".tmp_{seq}")), b"x"));
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    });

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let summary = guard
        .execute_clean(
            &[make_file_item(
                "hidden-incremental",
                target_dir.clone(),
                Some(cache_root),
                64,
            )],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("hidden dotfiles and transient writer must succeed or skip without error");

    writer.join().expect("join writer");
    assert_eq!(summary.failed_count, 0);
    assert_eq!(summary.succeeded_count + summary.skipped_count, 1);
}

#[cfg(unix)]
#[test]
fn nested_intermediate_hop_symlinks_to_etc_localtime_and_ssh_chains_are_strictly_blocked() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_root = home.join(".cache");
    let ssh_dir = home.join(".ssh");
    let ext_dir = tmp.path().join("ext");
    std::fs::create_dir_all(&cache_root).expect("mkdir cache");
    std::fs::create_dir_all(&ssh_dir).expect("mkdir ssh");
    std::fs::create_dir_all(&ext_dir).expect("mkdir ext");

    let sys_target = ["/usr/bin/env", "/bin/sh"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .expect("unix host must provide /usr/bin/env or /bin/sh")
        .to_path_buf();
    let sys_parent = sys_target.parent().expect("sys_target parent");
    let sys_leaf = sys_target.file_name().expect("sys_target file_name");

    // 1. Protected-prefix symlink chains through `~/.ssh/*` into `/usr/bin/*`:
    //    - `~/.ssh/link_to_sys` -> `/usr/bin/env`
    //    - `~/.ssh/dir_to_sys` -> `/usr/bin`
    let ssh_file_link = ssh_dir.join("link_to_sys");
    let ssh_dir_link = ssh_dir.join("dir_to_sys");
    symlink(&sys_target, &ssh_file_link).expect("symlink ssh -> sys_target");
    symlink(sys_parent, &ssh_dir_link).expect("symlink ssh -> sys_parent");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    // Multi-hop external relay `ext/mid_ssh_link` -> `~/.ssh/link_to_sys` and
    // `ext/alias_ssh` -> `~/.ssh`.
    let ext_mid_ssh = ext_dir.join("mid_ssh_link");
    let ext_alias_ssh = ext_dir.join("alias_ssh");
    symlink(&ssh_file_link, &ext_mid_ssh).expect("symlink ext -> ssh_file_link");
    symlink(&ssh_dir, &ext_alias_ssh).expect("symlink ext -> ssh_dir");

    let mut cases: Vec<(&str, PathBuf)> = vec![
        ("ssh-file-hop", ssh_file_link.clone()),
        ("ssh-dir-hop", ssh_dir_link.join(sys_leaf)),
        ("relative-ssh-hop", PathBuf::from("../../.ssh/link_to_sys")),
        ("ext-mid-ssh-hop", ext_mid_ssh),
        (
            "ext-alias-ssh-dir-hop",
            ext_alias_ssh.join("dir_to_sys").join(sys_leaf),
        ),
        ("enotdir-under-toolchain", sys_target.join("child")),
    ];

    let localtime = Path::new("/etc/localtime");
    if localtime.symlink_metadata().is_ok() {
        let ext_mid_localtime = ext_dir.join("mid_localtime");
        symlink(localtime, &ext_mid_localtime).expect("symlink ext -> /etc/localtime");
        cases.push(("etc-localtime-direct-hop", localtime.to_path_buf()));
        cases.push(("etc-localtime-multi-hop", ext_mid_localtime));
    }

    for (case_name, link_target) in cases {
        for mode in [
            DeletionMode::DryRun,
            DeletionMode::Trash,
            DeletionMode::Permanent,
            DeletionMode::Shred,
        ] {
            let dir = cache_root.join(format!("case-{case_name}-{mode:?}"));
            std::fs::create_dir_all(&dir).expect("mkdir case dir");
            symlink(&link_target, dir.join("nested")).expect("symlink nested");

            let res = guard.execute_clean(
                &[make_file_item(
                    &format!("{case_name}-{mode:?}"),
                    dir.clone(),
                    Some(cache_root.clone()),
                    16,
                )],
                mode,
                false,
                &inspector,
                None,
                &cancel,
            );
            match mode {
                DeletionMode::DryRun => {
                    let sum = res.expect("DryRun on non-protected dir reports without mutating");
                    assert_eq!(sum.succeeded_count, 1);
                }
                DeletionMode::Trash | DeletionMode::Permanent | DeletionMode::Shred => {
                    assert!(
                        matches!(
                            res,
                            Err(BroomieError::SafetyViolation(
                                SafetyError::ProtectedPath { .. }
                            ))
                        ),
                        "case {case_name} in {mode:?} must fail with ProtectedPath, got {res:?}"
                    );
                }
            }
            assert!(
                dir.join("nested").symlink_metadata().is_ok(),
                "rejected symlink must remain untouched for {case_name} in {mode:?}"
            );
        }
    }

    assert!(ssh_file_link.symlink_metadata().is_ok());
    assert!(ssh_dir_link.symlink_metadata().is_ok());
}

#[cfg(unix)]
static PATH_ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(unix)]
struct PathPrependGuard {
    prev_path: Option<std::ffi::OsString>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(unix)]
impl PathPrependGuard {
    fn prepend(bin_dir: &Path) -> Self {
        let lock = PATH_ENV_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev_path = std::env::var_os("PATH");
        let mut combined = std::ffi::OsString::from(bin_dir.as_os_str());
        if let Some(ref existing) = prev_path
            && !existing.is_empty()
        {
            combined.push(":");
            combined.push(existing);
        }
        // SAFETY: Serialized across tests via `PATH_ENV_TEST_LOCK` and restored by `Drop`.
        unsafe {
            std::env::set_var("PATH", combined);
        }
        Self {
            prev_path,
            _lock: lock,
        }
    }
}

#[cfg(unix)]
impl Drop for PathPrependGuard {
    fn drop(&mut self) {
        // SAFETY: Serialized via `PATH_ENV_TEST_LOCK`; restores original process `PATH`.
        unsafe {
            match self.prev_path.take() {
                Some(prev) => std::env::set_var("PATH", prev),
                None => std::env::remove_var("PATH"),
            }
        }
    }
}

#[cfg(unix)]
#[allow(clippy::expect_used)]
fn write_executable_shim_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;

    std::fs::create_dir_all(dir).expect("mkdir fake bin");
    let script_path = dir.join(name);
    std::fs::write(&script_path, body).expect("write shim script");
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod 0755 shim");
    script_path
}

#[cfg(unix)]
#[test]
fn go_modcache_mise_shim_error_falls_back_to_safe_readonly_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let fake_bin = tmp.path().join("fake_bin");
    write_executable_shim_script(
        &fake_bin,
        "go",
        "#!/bin/sh\n\
         cat >&2 <<'EOF'\n\
         mise ERROR No version is set for shim: go. Run `mise use -g go@1.27.4` to set a default, or `mise x go@1.27.4 -- go` to run it once.\n\
         mise ERROR Version: 2026.12.4 linux-x64 (2026-12-06)\n\
         mise ERROR Run with --verbose or MISE_VERBOSE=1 for more information\n\
         EOF\n\
         exit 1\n",
    );

    // Construct a Go-style module cache with 0o555 directories and 0o444 files.
    let mod_root = home.join("go/pkg/mod");
    let pkg_dir = mod_root.join("github.com/example/pkg@v1.2.3");
    let nested_dir = pkg_dir.join("internal/cache");
    std::fs::create_dir_all(&nested_dir).expect("mkdir modcache");
    let f1 = pkg_dir.join("go.mod");
    let f2 = nested_dir.join("module.zip");
    std::fs::write(&f1, b"module github.com/example/pkg\n").expect("write go.mod");
    std::fs::write(&f2, vec![b'z'; 8 * 1024]).expect("write zip");
    let expected_bytes =
        broomie_core::cleaners::fs_util::measure_path(&mod_root, &CancellationToken::new())
            .expect("measure mod_root")
            .0;
    assert!(expected_bytes > 0);

    // Mark files 0o444 and every directory under pkg/mod 0o555 (bottom-up).
    for f in [&f1, &f2] {
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o444)).expect("chmod 0444");
    }
    for d in [
        nested_dir.as_path(),
        pkg_dir.join("internal").as_path(),
        pkg_dir.as_path(),
        mod_root.join("github.com/example").as_path(),
        mod_root.join("github.com").as_path(),
        mod_root.as_path(),
    ] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).expect("chmod 0555");
    }

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory().expect("db");

    let item = CleanItem {
        id: "dev.go:modcache_test".to_string(),
        cleaner_id: "dev.go".to_string(),
        label: "Go Module Cache (GOMODCACHE)".to_string(),
        path: mod_root.clone(),
        allowed_root: Some(home.join("go/pkg")),
        size_bytes: expected_bytes,
        file_count: 2,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "go".to_string(),
            args: vec!["clean".to_string(), "-modcache".to_string()],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: vec!["go".to_string(), "gopls".to_string()],
        guard_app_label: Some("Go".to_string()),
        notes: None,
    };

    let _path_guard = PathPrependGuard::prepend(&fake_bin);
    let summary = guard
        .execute_clean(
            &[item],
            DeletionMode::Permanent,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("mise shim fallback must succeed cleanly");

    assert_eq!(summary.succeeded_count, 1);
    assert_eq!(summary.failed_count, 0);
    assert_eq!(summary.skipped_count, 0);
    assert_eq!(summary.freed_bytes, expected_bytes);
    assert_eq!(summary.outcomes[0].outcome, "Deleted");
    assert!(
        !mod_root.exists(),
        "read-only pkg/mod tree must be completely removed with 0 leftovers"
    );

    // Also verify Shred mode on a 0o555/0o444 tree with FileDelete (e.g. orphaned GOMODCACHE).
    let mod_shred = home.join("go/pkg/mod");
    let sub_shred = mod_shred.join("example.org/shred@v0.1.0");
    std::fs::create_dir_all(&sub_shred).expect("mkdir shred");
    let sf = sub_shred.join("data.bin");
    std::fs::write(&sf, b"shred-readonly-modcache").expect("write shred");
    std::fs::set_permissions(&sf, std::fs::Permissions::from_mode(0o444)).expect("chmod 0444");
    for d in [
        sub_shred.as_path(),
        mod_shred.join("example.org").as_path(),
        mod_shred.as_path(),
    ] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).expect("chmod 0555");
    }
    let shred_item = CleanItem {
        id: "dev.go:shred_test".to_string(),
        cleaner_id: "dev.go".to_string(),
        label: "Go Module Cache (GOMODCACHE)".to_string(),
        path: mod_shred.clone(),
        allowed_root: Some(home.join("go/pkg")),
        size_bytes: 23,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Moderate,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let shred_sum = guard
        .execute_clean(
            &[shred_item],
            DeletionMode::Shred,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("shred on readonly Go modcache succeeds");
    assert_eq!(shred_sum.succeeded_count, 1);
    assert!(!mod_shred.exists());
}

#[cfg(unix)]
#[test]
fn readonly_cache_cleanup_never_chmods_or_deletes_symlink_targets() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let ssh_dir = home.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("mkdir ssh");
    let ssh_key = ssh_dir.join("id_ed25519");
    std::fs::write(&ssh_key, b"PRIVATE-KEY").expect("write key");

    // Outside unprotected targets marked read-only: must remain 0o444/0o555 and intact.
    let outside_dir = home.join("Projects/keep_dir");
    std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
    let outside_file = outside_dir.join("keep.txt");
    std::fs::write(&outside_file, b"keep-me-intact").expect("write outside");
    std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o444))
        .expect("chmod 0444 outside_file");
    std::fs::set_permissions(&outside_dir, std::fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 outside_dir");

    // 1. Nested symlinks inside 0o555 cache dir pointing to unprotected outside files/dirs:
    //    only the symlink entry itself is unlinked; external targets are untouched & un-chmodded.
    let cache_dir = home.join("go/pkg/mod");
    let inner_dir = cache_dir.join("example.com/mod@v1.0.0");
    std::fs::create_dir_all(&inner_dir).expect("mkdir inner");
    let link_to_file = inner_dir.join("ext_file_link");
    let link_to_dir = inner_dir.join("ext_dir_link");
    symlink(&outside_file, &link_to_file).expect("symlink file");
    symlink(&outside_dir, &link_to_dir).expect("symlink dir");
    std::fs::set_permissions(&inner_dir, std::fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 inner");
    std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 cache");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    for mode in [DeletionMode::Permanent, DeletionMode::Shred] {
        if !cache_dir.exists() {
            std::fs::create_dir_all(&inner_dir).expect("remkdir inner");
            symlink(&outside_file, &link_to_file).expect("symlink file");
            symlink(&outside_dir, &link_to_dir).expect("symlink dir");
            std::fs::set_permissions(&inner_dir, std::fs::Permissions::from_mode(0o555))
                .expect("chmod 0555 inner");
            std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o555))
                .expect("chmod 0555 cache");
        }
        let item = make_file_item(
            "ro-symlink-test",
            cache_dir.clone(),
            Some(home.join("go/pkg")),
            8,
        );
        let sum = guard
            .execute_clean(
                &[item],
                mode,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("cleanup with safe external symlinks succeeds");
        assert_eq!(sum.succeeded_count, 1);
        assert!(!cache_dir.exists());

        let f_mode = std::fs::symlink_metadata(&outside_file)
            .expect("outside_file intact")
            .permissions()
            .mode()
            & 0o777;
        let d_mode = std::fs::symlink_metadata(&outside_dir)
            .expect("outside_dir intact")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(f_mode, 0o444, "external symlink target file mode changed!");
        assert_eq!(d_mode, 0o555, "external symlink target dir mode changed!");
        assert_eq!(
            std::fs::read(&outside_file).expect("read outside"),
            b"keep-me-intact"
        );
    }

    // 2. Protected symlink inside 0o555 cache dir must fail closed with ProtectedPath.
    let prot_cache = home.join("go/pkg/mod");
    std::fs::create_dir_all(&prot_cache).expect("mkdir prot_cache");
    symlink(&ssh_key, prot_cache.join("ssh_link")).expect("symlink ssh");
    std::fs::set_permissions(&prot_cache, std::fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 prot_cache");
    let prot_res = guard.execute_clean(
        &[make_file_item(
            "ro-prot-symlink",
            prot_cache.clone(),
            Some(home.join("go/pkg")),
            8,
        )],
        DeletionMode::Permanent,
        false,
        &inspector,
        None,
        &CancellationToken::new(),
    );
    assert!(matches!(
        prot_res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));
    assert!(ssh_key.exists());

    // 3. Top-level item.path being a symlink on a `dev.go` fallback must fail closed with
    //    SymlinkEscape and NEVER chmod or delete the symlink target.
    let fake_bin = tmp.path().join("fake_bin");
    write_executable_shim_script(
        &fake_bin,
        "go",
        "#!/bin/sh\necho 'mise ERROR No version is set for shim: go.' >&2\nexit 1\n",
    );
    let mod_symlink = home.join("go/pkg/mod_link");
    symlink(&outside_dir, &mod_symlink).expect("symlink mod_link -> outside_dir");
    let sym_item = CleanItem {
        id: "dev.go:sym_target".to_string(),
        cleaner_id: "dev.go".to_string(),
        label: "Go Module Cache (GOMODCACHE)".to_string(),
        path: mod_symlink.clone(),
        allowed_root: Some(home.join("go/pkg")),
        size_bytes: 16,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "go".to_string(),
            args: vec!["clean".to_string(), "-modcache".to_string()],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let _path_guard = PathPrependGuard::prepend(&fake_bin);
    let sym_res = guard.execute_clean(
        &[sym_item],
        DeletionMode::Permanent,
        false,
        &inspector,
        None,
        &CancellationToken::new(),
    );
    assert!(matches!(
        sym_res,
        Err(BroomieError::SafetyViolation(
            SafetyError::SymlinkEscape { .. }
        ))
    ));
    assert_eq!(
        std::fs::symlink_metadata(&outside_dir)
            .expect("outside_dir still exists")
            .permissions()
            .mode()
            & 0o777,
        0o555
    );
    assert!(outside_file.exists());

    // Restore write bit on temp dir so TempDir cleans up cleanly.
    std::fs::set_permissions(&prot_cache, std::fs::Permissions::from_mode(0o755))
        .expect("restore 0755");
    std::fs::set_permissions(&outside_dir, std::fs::Permissions::from_mode(0o755))
        .expect("restore 0755 outside");
}

#[cfg(unix)]
#[test]
fn opaque_cli_command_does_not_delete_path_on_shim_failure_and_sanitizes_error() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let fake_bin = tmp.path().join("fake_bin");
    write_executable_shim_script(
        &fake_bin,
        "docker",
        "#!/bin/sh\n\
         echo 'mise ERROR No version is set for shim: docker. Run `mise use -g docker@latest`.' >&2\n\
         echo 'mise ERROR Version: 2026.12.4 linux-x64 (2026-12-06)' >&2\n\
         echo 'mise ERROR Run with --verbose or MISE_VERBOSE=1 for more information' >&2\n\
         exit 1\n",
    );
    write_executable_shim_script(
        &fake_bin,
        "uv",
        "#!/bin/sh\n\
         echo 'No preset version installed for command uv' >&2\n\
         exit 1\n",
    );

    let docker_state = home.join(".docker");
    std::fs::create_dir_all(&docker_state).expect("mkdir docker");
    let docker_cfg = docker_state.join("config.json");
    std::fs::write(&docker_cfg, b"{\"auths\":{}}").expect("write docker cfg");

    let uv_cache = home.join(".cache/uv");
    std::fs::create_dir_all(&uv_cache).expect("mkdir uv");
    let uv_whl = uv_cache.join("keep.whl");
    std::fs::write(&uv_whl, b"wheel-bytes").expect("write uv");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    let docker_item = CleanItem {
        id: "dev.docker:system_prune".to_string(),
        cleaner_id: "dev.docker".to_string(),
        label: "Docker System Prune".to_string(),
        path: docker_state.clone(),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Caution,
        method: CleanMethod::CliCommand {
            program: "docker".to_string(),
            args: vec!["system".to_string(), "prune".to_string(), "-f".to_string()],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let uv_prune_item = CleanItem {
        id: "dev.python:uv_prune".to_string(),
        cleaner_id: "dev.python".to_string(),
        label: "uv Cache Prune (Unreferenced Only)".to_string(),
        path: uv_cache.clone(),
        allowed_root: None,
        size_bytes: 0,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Safe,
        method: CleanMethod::CliCommand {
            program: "uv".to_string(),
            args: vec![
                "cache".to_string(),
                "prune".to_string(),
                "--cache-dir".to_string(),
                uv_cache.to_string_lossy().into_owned(),
            ],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    assert!(
        !broomie_core::safety::cli_command_supports_safe_dir_fallback(
            &docker_item,
            "docker",
            &["system".into(), "prune".into(), "-f".into()],
        )
    );
    assert!(
        !broomie_core::safety::cli_command_supports_safe_dir_fallback(
            &uv_prune_item,
            "uv",
            &[
                "cache".into(),
                "prune".into(),
                "--cache-dir".into(),
                uv_cache.to_string_lossy().into_owned(),
            ],
        )
    );

    let _path_guard = PathPrependGuard::prepend(&fake_bin);
    let summary = guard
        .execute_clean(
            &[docker_item, uv_prune_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("batch returns failure summary");

    assert_eq!(summary.succeeded_count, 0);
    assert_eq!(summary.failed_count, 2);
    assert!(
        docker_cfg.exists(),
        "docker config dir must NEVER be deleted on shim failure"
    );
    assert!(
        uv_whl.exists(),
        "uv cache prune must NEVER fall back to deleting entire uv cache"
    );
    let docker_err = summary.outcomes[0].error.as_deref().unwrap_or("");
    assert!(
        docker_err.contains("version-manager shim for `docker`")
            && !docker_err.contains("Run with --verbose")
            && !docker_err.contains("mise ERROR Version:"),
        "expected sanitized single-line shim error, got: {docker_err}"
    );

    // Conversely, `uv cache clean --cache-dir` IS eligible for safe fallback when shim fails.
    let uv_clean_item = CleanItem {
        id: "dev.python:uv_clean".to_string(),
        cleaner_id: "dev.python".to_string(),
        label: "uv Package Cache".to_string(),
        path: uv_cache.clone(),
        allowed_root: Some(home.join(".cache")),
        size_bytes: 11,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "uv".to_string(),
            args: vec![
                "cache".to_string(),
                "clean".to_string(),
                "--cache-dir".to_string(),
                uv_cache.to_string_lossy().into_owned(),
            ],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let uv_sum = guard
        .execute_clean(
            &[uv_clean_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("uv cache clean fallback succeeds");
    assert_eq!(uv_sum.succeeded_count, 1);
    assert!(!uv_cache.exists());
}

#[test]
fn clean_method_and_legacy_clean_item_serde_backwards_compatible() {
    let legacy_json = r#"{
        "id": "dev.go:_home_u_go_pkg_mod",
        "cleaner_id": "dev.go",
        "label": "Go Module Cache (GOMODCACHE)",
        "path": "/home/u/go/pkg/mod",
        "allowed_root": null,
        "size_bytes": 1024,
        "file_count": 4,
        "category": "DevGlobal",
        "risk": "Moderate",
        "method": {
            "CliCommand": {
                "program": "go",
                "args": ["clean", "-modcache"]
            }
        },
        "selected_by_default": false,
        "requires_elevation": null,
        "active_pids": [],
        "activity": null,
        "notes": null
    }"#;
    let decoded: CleanItem =
        serde_json::from_str(legacy_json).expect("legacy CleanItem JSON must deserialize");
    assert_eq!(
        decoded.method,
        CleanMethod::CliCommand {
            program: "go".to_string(),
            args: vec!["clean".to_string(), "-modcache".to_string()],
        }
    );
    assert!(decoded.guard_process_names.is_empty());
    assert!(decoded.guard_app_label.is_none());

    let encoded = serde_json::to_string(&decoded).expect("serialize CleanItem");
    let redecoded: CleanItem = serde_json::from_str(&encoded).expect("roundtrip CleanItem");
    assert_eq!(redecoded.method, decoded.method);
    assert!(
        broomie_core::safety::cli_command_supports_safe_dir_fallback(
            &redecoded,
            "go",
            &["clean".to_string(), "-modcache".to_string()],
        )
    );
}

#[cfg(unix)]
#[test]
fn go_modcache_trash_mode_relaxes_validated_readonly_tree_and_never_chmods_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let fake_bin = tmp.path().join("fake_bin");
    write_executable_shim_script(
        &fake_bin,
        "go",
        "#!/bin/sh\n\
         echo '\x1b[31mmise ERROR\x1b[0m No version is set for shim: go.' >&2\n\
         exit 1\n",
    );
    write_executable_shim_script(
        &fake_bin,
        "mise",
        "#!/bin/sh\n\
         echo 'mise ERROR go@1.22.0 is not installed' >&2\n\
         exit 1\n",
    );

    let ssh_dir = home.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("mkdir ssh");
    let ssh_key = ssh_dir.join("id_ed25519");
    std::fs::write(&ssh_key, b"PRIVATE-KEY").expect("write key");

    // External read-only target referenced by nested symlinks: must stay 0o444/0o555 and intact.
    let outside_dir = home.join("Projects/keep_readonly");
    std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
    let outside_file = outside_dir.join("keep.txt");
    std::fs::write(&outside_file, b"keep-trash-ext").expect("write outside");
    std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o444))
        .expect("chmod 0444 outside_file");
    std::fs::set_permissions(&outside_dir, std::fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 outside_dir");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    // Probe whether the OS Trash backend works in this environment using a normal writable dir.
    let canary_dir = home.join(".cache/trash-canary");
    std::fs::create_dir_all(&canary_dir).expect("mkdir canary");
    std::fs::write(canary_dir.join("ok.txt"), b"ok").expect("write canary");
    #[cfg(target_os = "linux")]
    let canon_canary = std::fs::canonicalize(&canary_dir).expect("canon canary");
    let canary_sum = guard
        .execute_clean(
            &[make_file_item(
                "canary-trash",
                canary_dir.clone(),
                Some(home.join(".cache")),
                2,
            )],
            DeletionMode::Trash,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("canary trash returns summary");
    let trash_available = canary_sum.succeeded_count == 1;
    #[cfg(target_os = "linux")]
    if trash_available && let Ok(items) = trash::os_limited::list() {
        let matching: Vec<_> = items
            .into_iter()
            .filter(|t| t.original_path() == canon_canary)
            .collect();
        if !matching.is_empty() {
            trash::os_limited::purge_all(matching).expect("purge canary trash item");
        }
    }

    // 1. execute_cli_safe_dir_fallback in DeletionMode::Trash with 0o555 root + 0o555 subdirs + 0o444 files
    //    + nested external symlinks.
    let mod_root = home.join("go/pkg/mod");
    let pkg_dir = mod_root.join("github.com/example/pkg@v1.0.0");
    let nested_dir = pkg_dir.join("internal");
    std::fs::create_dir_all(&nested_dir).expect("mkdir modcache");
    let f1 = pkg_dir.join("go.mod");
    let f2 = nested_dir.join("mod.zip");
    std::fs::write(&f1, b"module example\n").expect("write go.mod");
    std::fs::write(&f2, b"payload-123456").expect("write zip");
    symlink(&outside_file, nested_dir.join("ext_file_link")).expect("symlink file");
    symlink(&outside_dir, nested_dir.join("ext_dir_link")).expect("symlink dir");
    for f in [&f1, &f2] {
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o444)).expect("chmod 0444");
    }
    for d in [
        nested_dir.as_path(),
        pkg_dir.as_path(),
        mod_root.join("github.com/example").as_path(),
        mod_root.join("github.com").as_path(),
        mod_root.as_path(),
    ] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).expect("chmod 0555");
    }
    #[cfg(target_os = "linux")]
    let canon_mod_root = std::fs::canonicalize(&mod_root).expect("canon mod_root");

    {
        let _path_guard = PathPrependGuard::prepend(&fake_bin);
        let cli_item = CleanItem {
            id: "dev.go:modcache_trash".to_string(),
            cleaner_id: "dev.go".to_string(),
            label: "Go Module Cache (GOMODCACHE)".to_string(),
            path: mod_root.clone(),
            allowed_root: Some(home.join("go/pkg")),
            size_bytes: 29,
            file_count: 2,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "go".to_string(),
                args: vec!["clean".to_string(), "-modcache".to_string()],
            },
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let cli_trash_sum = guard
            .execute_clean(
                &[cli_item],
                DeletionMode::Trash,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("CLI fallback Trash returns summary");
        if trash_available {
            assert_eq!(cli_trash_sum.succeeded_count, 1);
            assert_eq!(cli_trash_sum.failed_count, 0);
            assert_eq!(cli_trash_sum.outcomes[0].outcome, "Trashed");
            assert!(!mod_root.exists());
            #[cfg(target_os = "linux")]
            {
                let matching: Vec<_> = trash::os_limited::list()
                    .expect("list trash")
                    .into_iter()
                    .filter(|t| t.original_path() == canon_mod_root)
                    .collect();
                assert!(
                    !matching.is_empty(),
                    "trashed modcache must appear in FreeDesktop Trash"
                );
                trash::os_limited::purge_all(matching)
                    .expect("purging trashed Go modcache must succeed without EACCES");
            }
        } else {
            assert_eq!(cli_trash_sum.outcomes[0].outcome, "Failed");
        }

        // Also verify `mise uninstall` real error is NEVER rewritten as an unconfigured shim error.
        let mise_item = CleanItem {
            id: "dev.mise:uninstall_test".to_string(),
            cleaner_id: "dev.mise".to_string(),
            label: "mise Runtime".to_string(),
            path: home.join(".local/share/mise/installs/go/1.22.0"),
            allowed_root: None,
            size_bytes: 0,
            file_count: 1,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "mise".to_string(),
                args: vec![
                    "uninstall".to_string(),
                    "--yes".to_string(),
                    "go@1.22.0".to_string(),
                ],
            },
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let mise_sum = guard
            .execute_clean(
                &[mise_item],
                DeletionMode::Trash,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("mise uninstall batch returns failure summary");
        assert_eq!(mise_sum.failed_count, 1);
        let mise_err = mise_sum.outcomes[0].error.as_deref().unwrap_or("");
        assert!(
            mise_err.contains("mise ERROR go@1.22.0 is not installed")
                && !mise_err.contains("version-manager shim for"),
            "mise CLI error must not be rewritten as shim error: {mise_err}"
        );
    }

    // 2. Direct CleanMethod::FileDelete in DeletionMode::Trash with 0o755 root + 0o555 subdirs
    //    + 0o444 files + nested external symlinks (protects against Trash-poisoning layout).
    let fd_mod = home.join("go/pkg/mod_filedelete");
    let fd_sub = fd_mod.join("example.org/ro@v0.2.0");
    std::fs::create_dir_all(&fd_sub).expect("mkdir fd_sub");
    let fd_file = fd_sub.join("pkg.go");
    std::fs::write(&fd_file, b"package ro\n").expect("write pkg.go");
    symlink(&outside_file, fd_sub.join("ext_file_link")).expect("symlink file");
    symlink(&outside_dir, fd_sub.join("ext_dir_link")).expect("symlink dir");
    std::fs::set_permissions(&fd_file, std::fs::Permissions::from_mode(0o444)).expect("chmod 0444");
    for d in [fd_sub.as_path(), fd_mod.join("example.org").as_path()] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).expect("chmod 0555");
    }
    #[cfg(target_os = "linux")]
    let canon_fd_mod = std::fs::canonicalize(&fd_mod).expect("canon fd_mod");

    let fd_sum = guard
        .execute_clean(
            &[make_file_item(
                "dev.go:filedelete_trash",
                fd_mod.clone(),
                Some(home.join("go/pkg")),
                11,
            )],
            DeletionMode::Trash,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("FileDelete Trash returns summary");
    if trash_available {
        assert_eq!(fd_sum.succeeded_count, 1);
        assert_eq!(fd_sum.outcomes[0].outcome, "Trashed");
        assert!(!fd_mod.exists());
        #[cfg(target_os = "linux")]
        {
            let matching: Vec<_> = trash::os_limited::list()
                .expect("list trash")
                .into_iter()
                .filter(|t| t.original_path() == canon_fd_mod)
                .collect();
            assert!(!matching.is_empty());
            trash::os_limited::purge_all(matching)
                .expect("purging trashed 0o755/0o555 tree must succeed without EACCES");
        }
    }

    // 3. Direct FileDelete in DeletionMode::Trash on a standalone 0o444 regular file.
    let ro_single = home.join("go/pkg/readonly-single.txt");
    std::fs::write(&ro_single, b"readonly-single").expect("write ro_single");
    std::fs::set_permissions(&ro_single, std::fs::Permissions::from_mode(0o444))
        .expect("chmod 0444 ro_single");
    #[cfg(target_os = "linux")]
    let canon_ro_single = std::fs::canonicalize(&ro_single).expect("canon ro_single");
    let ro_single_sum = guard
        .execute_clean(
            &[make_file_item(
                "ro-single-trash",
                ro_single.clone(),
                Some(home.join("go/pkg")),
                15,
            )],
            DeletionMode::Trash,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("Trash on 0o444 regular file returns summary");
    if trash_available {
        assert_eq!(ro_single_sum.succeeded_count, 1);
        assert!(!ro_single.exists());
        #[cfg(target_os = "linux")]
        {
            let matching: Vec<_> = trash::os_limited::list()
                .expect("list trash")
                .into_iter()
                .filter(|t| t.original_path() == canon_ro_single)
                .collect();
            if !matching.is_empty() {
                trash::os_limited::purge_all(matching).expect("purge ro_single");
            }
        }
    }

    // 4. External symlink targets must remain completely untouched and un-chmodded (0o444/0o555).
    assert_eq!(
        std::fs::symlink_metadata(&outside_file)
            .expect("outside_file intact")
            .permissions()
            .mode()
            & 0o777,
        0o444,
        "external symlink target file permissions must never change during Trash"
    );
    assert_eq!(
        std::fs::symlink_metadata(&outside_dir)
            .expect("outside_dir intact")
            .permissions()
            .mode()
            & 0o777,
        0o555,
        "external symlink target dir permissions must never change during Trash"
    );
    assert_eq!(
        std::fs::read(&outside_file).expect("read outside"),
        b"keep-trash-ext"
    );

    // 5. Protected symlink inside 0o555 tree in DeletionMode::Trash must fail closed with
    //    ProtectedPath BEFORE relaxing any directory/file permissions.
    let prot_root = home.join("go/pkg/mod_prot");
    let prot_sub = prot_root.join("sub");
    std::fs::create_dir_all(&prot_sub).expect("mkdir prot_sub");
    let prot_leaf = prot_sub.join("a.txt");
    std::fs::write(&prot_leaf, b"keep-mode").expect("write prot_leaf");
    symlink(&ssh_key, prot_sub.join("ssh_link")).expect("symlink ssh");
    std::fs::set_permissions(&prot_leaf, std::fs::Permissions::from_mode(0o444))
        .expect("chmod 0444 prot_leaf");
    std::fs::set_permissions(&prot_sub, std::fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 prot_sub");
    std::fs::set_permissions(&prot_root, std::fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 prot_root");

    let prot_res = guard.execute_clean(
        &[make_file_item(
            "prot-trash-no-chmod",
            prot_root.clone(),
            Some(home.join("go/pkg")),
            9,
        )],
        DeletionMode::Trash,
        false,
        &inspector,
        None,
        &CancellationToken::new(),
    );
    assert!(matches!(
        prot_res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));
    assert_eq!(
        std::fs::symlink_metadata(&prot_root)
            .expect("prot_root")
            .permissions()
            .mode()
            & 0o777,
        0o555,
        "rejected tree must NOT be chmodded before validation completes"
    );
    assert_eq!(
        std::fs::symlink_metadata(&prot_sub)
            .expect("prot_sub")
            .permissions()
            .mode()
            & 0o777,
        0o555
    );
    assert_eq!(
        std::fs::symlink_metadata(&prot_leaf)
            .expect("prot_leaf")
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    assert!(ssh_key.exists());

    // Restore write bits so TempDir cleans up cleanly.
    for d in [
        outside_dir.as_path(),
        prot_root.as_path(),
        prot_sub.as_path(),
    ] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).expect("restore 0755");
    }
    if mod_root.exists() {
        for d in [
            mod_root.as_path(),
            mod_root.join("github.com").as_path(),
            mod_root.join("github.com/example").as_path(),
            pkg_dir.as_path(),
            nested_dir.as_path(),
        ] {
            if d.exists() {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))
                    .expect("restore 0755");
            }
        }
    }
    if fd_mod.exists() {
        for d in [fd_mod.join("example.org").as_path(), fd_sub.as_path()] {
            if d.exists() {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))
                    .expect("restore 0755");
            }
        }
    }
}
