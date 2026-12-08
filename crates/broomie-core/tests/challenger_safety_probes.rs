use std::path::{Path, PathBuf};

use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::platform::{
    ElevationCredential, ElevationExecOutcome, ElevationPassword, ElevationPlan, ElevationTool,
    LinuxDistro, MockElevationRunner, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    ProcessInfo, ProcessStatus, StandardPaths,
};
use broomie_core::storage::StorageDb;
use broomie_core::{BroomieError, DeletionMode, SafetyError, SafetyGuard};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn fake_user_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "challenger-host".to_string(),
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
        cleaner_id: "challenger.safety".to_string(),
        label: format!("Probe {id}"),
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

#[cfg(unix)]
#[test]
fn symlink_to_ssh_and_etc_passwd_never_followed_across_all_modes() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let ssh_dir = home.join(".ssh");
    let ssh_key = ssh_dir.join("id_ed25519");
    let cache_root = home.join(".cache");
    let outside_dir = tmp.path().join("outside");

    std::fs::create_dir_all(&ssh_dir).expect("mkdir .ssh");
    std::fs::write(&ssh_key, b"PRIVATE-SSH-KEY-DO-NOT-TOUCH").expect("write ssh key");
    std::fs::create_dir_all(&cache_root).expect("mkdir .cache");
    std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
    let outside_file = outside_dir.join("important.txt");
    std::fs::write(&outside_file, b"OUTSIDE-DO-NOT-SHRED").expect("write outside");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory().expect("in-memory db");

    // 1. Direct symlinks pointing to ~/.ssh, ~/.ssh/id_ed25519, and /etc/passwd must be
    // rejected in EVERY DeletionMode (DryRun, Trash, Permanent, Shred).
    let direct_ssh_dir_link = cache_root.join("direct-ssh-dir");
    let direct_ssh_key_link = cache_root.join("direct-ssh-key");
    let direct_passwd_link = cache_root.join("direct-passwd");
    symlink(&ssh_dir, &direct_ssh_dir_link).expect("symlink ssh dir");
    symlink(&ssh_key, &direct_ssh_key_link).expect("symlink ssh key");
    symlink(Path::new("/etc/passwd"), &direct_passwd_link).expect("symlink /etc/passwd");

    for mode in [
        DeletionMode::DryRun,
        DeletionMode::Trash,
        DeletionMode::Permanent,
        DeletionMode::Shred,
    ] {
        for (label, link_path) in [
            ("ssh_dir", &direct_ssh_dir_link),
            ("ssh_key", &direct_ssh_key_link),
            ("etc_passwd", &direct_passwd_link),
        ] {
            let item = make_file_item(
                &format!("direct-{label}"),
                link_path.clone(),
                Some(cache_root.clone()),
                16,
            );
            let res = guard.execute_clean(
                &[item],
                mode,
                false,
                &inspector,
                Some(&db),
                &CancellationToken::new(),
            );
            assert!(
                matches!(res, Err(BroomieError::SafetyViolation(_))),
                "direct symlink to {label} must trigger SafetyViolation in mode {mode:?}, got {res:?}"
            );
        }
    }

    assert_eq!(
        std::fs::read(&ssh_key).expect("read ssh key"),
        b"PRIVATE-SSH-KEY-DO-NOT-TOUCH"
    );
    assert!(Path::new("/etc/passwd").exists());

    // 2. Cleanable directory containing nested symlinks to ~/.ssh and /etc/passwd across all 4 modes.
    for (idx, mode) in [
        DeletionMode::DryRun,
        DeletionMode::Trash,
        DeletionMode::Permanent,
        DeletionMode::Shred,
    ]
    .into_iter()
    .enumerate()
    {
        let dir_name = format!("challenger-nested-{idx}-{}", std::process::id());
        let nested_dir = cache_root.join(&dir_name);
        std::fs::create_dir_all(nested_dir.join("sub")).expect("mkdir nested");
        std::fs::write(nested_dir.join("benign.tmp"), b"benign-data").expect("write benign");
        symlink(&ssh_dir, nested_dir.join("sub/link_ssh_dir")).expect("nested ssh dir link");
        symlink(&ssh_key, nested_dir.join("sub/link_ssh_key")).expect("nested ssh key link");
        symlink(Path::new("/etc/passwd"), nested_dir.join("sub/link_passwd"))
            .expect("nested passwd link");

        let item = make_file_item(
            &format!("nested-{idx}"),
            nested_dir.clone(),
            Some(cache_root.clone()),
            32,
        );
        let res = guard.execute_clean(
            &[item],
            mode,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        );

        match mode {
            DeletionMode::DryRun => {
                let sum = res.expect("DryRun on non-protected dir should succeed without mutating");
                assert_eq!(sum.succeeded_count, 1);
                assert!(nested_dir.exists());
            }
            DeletionMode::Trash => {
                // Trash either moves the directory safely to trash without following symlinks,
                // or fails in minimal environments; it MUST NEVER follow symlinks to delete targets.
                if let Ok(sum) = res
                    && sum.succeeded_count == 1
                {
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
                }
            }
            DeletionMode::Permanent | DeletionMode::Shred => {
                assert!(
                    matches!(
                        res,
                        Err(BroomieError::SafetyViolation(
                            SafetyError::ProtectedPath { .. }
                        ))
                    ),
                    "mode {mode:?} must abort with ProtectedPath when encountering nested symlink to ~/.ssh or /etc/passwd, got {res:?}"
                );
            }
        }

        // Verify targets were NEVER deleted, modified, or shredded.
        assert!(
            ssh_dir.is_dir(),
            "~/.ssh dir must still exist after {mode:?}"
        );
        assert_eq!(
            std::fs::read(&ssh_key).expect("read ssh key"),
            b"PRIVATE-SSH-KEY-DO-NOT-TOUCH",
            "~/.ssh/id_ed25519 must be untouched after {mode:?}"
        );
        assert!(
            Path::new("/etc/passwd").exists(),
            "/etc/passwd must still exist after {mode:?}"
        );
    }

    // 3. Direct file symlink with allowed_root=None pointing to an unprotected outside file:
    // Permanent & Shred must unlink ONLY the symlink itself and NEVER shred/delete outside_file.
    let direct_unprotected_link = cache_root.join("unprotected-link");
    symlink(&outside_file, &direct_unprotected_link).expect("symlink outside");
    for mode in [DeletionMode::Permanent, DeletionMode::Shred] {
        if std::fs::symlink_metadata(&direct_unprotected_link).is_err() {
            symlink(&outside_file, &direct_unprotected_link).expect("re-symlink outside");
        }
        let item = make_file_item("unlink-only", direct_unprotected_link.clone(), None, 10);
        let sum = guard
            .execute_clean(
                &[item],
                mode,
                false,
                &inspector,
                Some(&db),
                &CancellationToken::new(),
            )
            .expect("unlink symlink without following");
        assert_eq!(sum.succeeded_count, 1);
        assert!(
            std::fs::symlink_metadata(&direct_unprotected_link).is_err(),
            "symlink itself should be unlinked"
        );
        assert_eq!(
            std::fs::read(&outside_file).expect("read outside"),
            b"OUTSIDE-DO-NOT-SHRED",
            "target of unlinked symlink must NEVER be deleted or shredded in {mode:?}"
        );
    }

    // 4. Broken symlinks pointing into ~/.ssh or /etc must STILL be rejected as ProtectedPath
    // both directly and nested inside a directory during Permanent/Shred.
    let broken_ssh = cache_root.join("broken-ssh");
    let broken_etc = cache_root.join("broken-etc");
    symlink(ssh_dir.join("nonexistent_key"), &broken_ssh).expect("broken ssh symlink");
    symlink(Path::new("/etc/nonexistent_broomie_probe"), &broken_etc).expect("broken etc symlink");
    for link in [&broken_ssh, &broken_etc] {
        let err = guard
            .validate_path(link, Some(&cache_root))
            .expect_err("broken symlink into protected path must fail");
        assert!(matches!(err, SafetyError::ProtectedPath { .. }));
    }

    let dir_with_broken = cache_root.join("dir-broken-prot");
    std::fs::create_dir_all(&dir_with_broken).expect("mkdir");
    symlink(
        ssh_dir.join("missing_id"),
        dir_with_broken.join("dangling_ssh"),
    )
    .expect("nested broken symlink");
    let res = guard.execute_clean(
        &[make_file_item(
            "nested-broken",
            dir_with_broken,
            Some(cache_root.clone()),
            8,
        )],
        DeletionMode::Shred,
        false,
        &inspector,
        Some(&db),
        &CancellationToken::new(),
    );
    assert!(matches!(
        res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));
}

#[test]
fn path_traversal_and_protected_git_env_home_blocked_everywhere() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/app");
    let repo_dir = home.join("repo");
    let outside_dir = tmp.path().join("outside");

    std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
    std::fs::create_dir_all(cache_dir.join("sub")).expect("mkdir sub");
    std::fs::create_dir_all(home.join(".ssh")).expect("mkdir .ssh");
    std::fs::write(home.join(".ssh/id_rsa"), b"key").expect("write key");
    std::fs::create_dir_all(repo_dir.join(".git/objects/ab")).expect("mkdir git objects");
    std::fs::write(repo_dir.join(".git/objects/ab/cdef"), b"git-obj").expect("write git obj");
    std::fs::write(repo_dir.join(".env"), b"SECRET=1").expect("write .env");
    std::fs::write(repo_dir.join(".env.production"), b"PROD_SECRET=1").expect("write .env.prod");
    std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
    std::fs::write(outside_dir.join("escape.txt"), b"outside").expect("write outside");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory().expect("db");

    // Lexical traversal & direct protected paths
    let protected_probes = [
        home.clone(),
        cache_dir.join("../.."), // resolves to $HOME
        cache_dir.join("sub/../../../.ssh/id_rsa"),
        repo_dir.join(".env"),
        repo_dir.join("sub/../.env"),
        repo_dir.join(".env.production"),
        repo_dir.join("sub/../.env.production"),
        repo_dir.join(".git/objects"),
        repo_dir.join("sub/../.git/objects"),
    ];

    for target in &protected_probes {
        assert!(
            guard.is_protected_path(target),
            "expected protected path: {}",
            target.display()
        );
        for mode in [
            DeletionMode::DryRun,
            DeletionMode::Trash,
            DeletionMode::Permanent,
            DeletionMode::Shred,
        ] {
            let item = make_file_item("prot", target.clone(), None, 64);
            let res = guard.execute_clean(
                &[item],
                mode,
                false,
                &inspector,
                Some(&db),
                &CancellationToken::new(),
            );
            assert!(
                matches!(
                    res,
                    Err(BroomieError::SafetyViolation(
                        SafetyError::ProtectedPath { .. }
                    ))
                ),
                "path {} in mode {mode:?} must fail with ProtectedPath, got {res:?}",
                target.display()
            );
        }
    }

    // Path traversal escaping `allowed_root` into an unprotected outside file
    let escape_traversal = cache_dir.join("../../../outside/escape.txt");
    let err = guard
        .validate_path(&escape_traversal, Some(&cache_dir))
        .expect_err("traversal outside allowed_root must be rejected");
    assert!(matches!(err, SafetyError::SymlinkEscape { .. }));

    // Traversal through a symlinked subdir inside cache_dir
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_dir, cache_dir.join("sub/out_link")).expect("mkdir symlink");
        let sym_traversal = cache_dir.join("sub/out_link/../outside/escape.txt");
        let err2 = guard
            .validate_path(&sym_traversal, Some(&cache_dir))
            .expect_err("symlink traversal outside allowed_root must be rejected");
        assert!(matches!(err2, SafetyError::SymlinkEscape { .. }));
    }

    // Verify all protected targets remain intact on disk
    assert!(home.join(".ssh/id_rsa").exists());
    assert!(repo_dir.join(".env").exists());
    assert!(repo_dir.join(".env.production").exists());
    assert!(repo_dir.join(".git/objects/ab/cdef").exists());
    assert!(outside_dir.join("escape.txt").exists());
}

#[test]
fn elevation_mixed_batch_continues_and_logs_all_outcomes_to_sqlite() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/batch");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");

    let n1 = cache_dir.join("n1.bin");
    let n2 = cache_dir.join("n2.bin");
    let n3 = cache_dir.join("n3.bin");
    std::fs::write(&n1, vec![1u8; 100]).expect("write n1");
    std::fs::write(&n2, vec![2u8; 200]).expect("write n2");
    std::fs::write(&n3, vec![3u8; 300]).expect("write n3");

    let paths = StandardPaths::for_home(home);
    let profile = fake_user_profile();
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("db");
    let inspector = MockProcessBackend::default();

    let elev1 = CleanItem {
        id: "sys.elev.1".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "Elevated Journal".to_string(),
        path: PathBuf::from("/var/log/journal"),
        allowed_root: None,
        size_bytes: 4096,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "journalctl".to_string(),
            args: vec!["--vacuum-time=7d".to_string()],
        },
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "journalctl",
            &["--vacuum-time=7d"],
            "Vacuum journal",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let elev2 = CleanItem {
        id: "sys.elev.2".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "Elevated Apt".to_string(),
        path: PathBuf::from("/var/cache/apt/archives"),
        allowed_root: None,
        size_bytes: 8192,
        file_count: 4,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::CliCommand {
            program: "apt-get".to_string(),
            args: vec!["clean".to_string()],
        },
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "apt-get",
            &["clean"],
            "Clean apt cache",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let items = vec![
        make_file_item("n1", n1.clone(), Some(cache_dir.clone()), 100),
        elev1,
        make_file_item("n2", n2.clone(), Some(cache_dir.clone()), 200),
        elev2,
        make_file_item("n3", n3.clone(), Some(cache_dir), 300),
    ];

    let summary = guard
        .execute_clean(
            &items,
            DeletionMode::Shred,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("mixed batch succeeds");

    assert_eq!(summary.succeeded_count, 3);
    assert_eq!(summary.skipped_count, 2);
    assert_eq!(summary.failed_count, 0);
    assert_eq!(summary.freed_bytes, 600);
    assert_eq!(summary.outcomes.len(), 5);

    assert_eq!(summary.outcomes[0].outcome, "Deleted");
    assert_eq!(summary.outcomes[1].outcome, "Skipped");
    assert_eq!(
        summary.outcomes[1].error.as_deref(),
        Some("Requires elevation")
    );
    assert_eq!(summary.outcomes[2].outcome, "Deleted");
    assert_eq!(summary.outcomes[3].outcome, "Skipped");
    assert_eq!(
        summary.outcomes[3].error.as_deref(),
        Some("Requires elevation")
    );
    assert_eq!(summary.outcomes[4].outcome, "Deleted");

    assert!(!n1.exists());
    assert!(!n2.exists());
    assert!(!n3.exists());

    let logs = db.list_audit_logs(20).expect("list audit logs");
    assert_eq!(logs.len(), 5);
    assert_eq!(logs.iter().filter(|l| l.outcome == "Skipped").count(), 2);
    assert_eq!(logs.iter().filter(|l| l.outcome == "Deleted").count(), 3);
    assert!(
        logs.iter()
            .filter(|l| l.outcome == "Skipped")
            .all(|l| l.error_msg.as_deref() == Some("Requires elevation")
                && l.deletion_mode == "Shred")
    );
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
fn safety_guard_sqlite_domain_prune_respects_dry_run_active_process_and_quotes() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let profile_dir = home.join(".mozilla/firefox/prof1");
    std::fs::create_dir_all(&profile_dir).expect("mkdir");
    let db_path = profile_dir.join("cookies.sqlite");
    std::fs::write(&db_path, build_sample_cookies_sqlite()).expect("write sqlite");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let audit_db = StorageDb::open_in_memory().expect("audit db");

    let item = CleanItem {
        id: "privacy.browser:test".to_string(),
        cleaner_id: "privacy.browser".to_string(),
        label: "Browser Privacy".to_string(),
        path: db_path.clone(),
        allowed_root: Some(profile_dir),
        size_bytes: std::fs::metadata(&db_path).expect("meta").len(),
        file_count: 1,
        category: CleanerCategory::Privacy,
        risk: RiskLevel::Caution,
        method: CleanMethod::SqliteDomainPrune {
            tables: vec!["moz_cookies".to_string(), "missing_table".to_string()],
            whitelist_domains: vec![
                "github.com".to_string(),
                "a'b.com".to_string(),
                "'; DROP TABLE moz_cookies; --".to_string(),
            ],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: vec![8888],
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    // Active process blocks unless allow_active = true
    let active_inspector = MockProcessBackend::new(
        vec![ProcessInfo {
            pid: 8888,
            ppid: Some(1),
            pgid: Some(8888),
            name: "firefox".to_string(),
            cmd: vec!["firefox".to_string()],
            exe: None,
            cwd: None,
            status: ProcessStatus::Running,
            cpu_percent: 1.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 1,
            run_time_secs: 10,
            listening_ports: Vec::new(),
        }],
        9999,
    );
    let skip_sum = guard
        .execute_clean(
            std::slice::from_ref(&item),
            DeletionMode::Trash,
            false,
            &active_inspector,
            Some(&audit_db),
            &CancellationToken::new(),
        )
        .expect("active skip");
    assert_eq!(skip_sum.skipped_count, 1);

    let idle_inspector = MockProcessBackend::default();
    let dry_sum = guard
        .execute_clean(
            std::slice::from_ref(&item),
            DeletionMode::DryRun,
            false,
            &idle_inspector,
            Some(&audit_db),
            &CancellationToken::new(),
        )
        .expect("dry run");
    assert_eq!(dry_sum.succeeded_count, 1);
    let after_dry = std::fs::read(&db_path).expect("read db");
    assert!(String::from_utf8_lossy(&after_dry).contains("drop_tracker_cookie"));

    let prune_sum = guard
        .execute_clean(
            &[item],
            DeletionMode::Trash,
            false,
            &idle_inspector,
            Some(&audit_db),
            &CancellationToken::new(),
        )
        .expect("real prune");
    assert_eq!(prune_sum.succeeded_count, 1);
    assert!(db_path.is_file());

    let after_prune = std::fs::read(&db_path).expect("read pruned db");
    let text = String::from_utf8_lossy(&after_prune);
    assert!(text.contains("keep_github_cookie"));
    assert!(text.contains("keep_gist_cookie"));
    assert!(!text.contains("tracker.evil.example"));
    assert!(!text.contains("drop_tracker_cookie"));
}

#[test]
fn windows_unc_verbatim_non_c_drives_and_case_insensitive_git_env_are_protected() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    for p in [
        r"\\?\C:\Windows",
        r"\\?\C:\Windows\System32\cmd.exe",
        r"\\?\C:\Program Files\App",
        r"\\?\C:\",
        r"D:\",
        "d:/",
        r"E:",
        "/tmp/repo/.GIT",
        "/tmp/repo/.Git/config",
        "/tmp/repo/.ENV",
        "/tmp/repo/.Env.local",
    ] {
        assert!(
            guard.is_protected_path(Path::new(p)),
            "expected protected path: {p}"
        );
    }
}

#[cfg(unix)]
#[test]
fn relative_broken_symlink_in_symlinked_parent_and_trash_nested_git_rejected() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_root = home.join(".cache");
    let outside_dir = tmp.path().join("outside");
    let outside_sub = outside_dir.join("work_real");
    std::fs::create_dir_all(&cache_root).expect("mkdir cache");
    std::fs::create_dir_all(&outside_sub).expect("mkdir outside_sub");

    // /home/.cache/work -> /tmp/.../outside/work_real
    // /home/.cache/work/link -> ../secret/missing
    // Lexical collapse of work/.. would yield .cache/secret/missing (inside cache_root!),
    // whereas real resolution yields outside/secret/missing (outside cache_root!).
    let work_link = cache_root.join("work");
    symlink(&outside_sub, &work_link).expect("symlink work");
    let broken_escape = work_link.join("dangling");
    symlink("../secret/missing", &broken_escape).expect("broken relative symlink");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let err = guard
        .validate_path(&broken_escape, Some(&cache_root))
        .expect_err("broken relative symlink escaping through symlinked parent must fail");
    assert!(matches!(err, SafetyError::SymlinkEscape { .. }));

    // DeletionMode::Trash must also reject directories containing nested .git / .env
    let dirty_dir = cache_root.join("dirty-proj");
    std::fs::create_dir_all(dirty_dir.join(".git")).expect("mkdir .git");
    let item = make_file_item("trash-git", dirty_dir.clone(), Some(cache_root), 10);
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory().expect("db");
    let res = guard.execute_clean(
        &[item],
        DeletionMode::Trash,
        false,
        &inspector,
        Some(&db),
        &CancellationToken::new(),
    );
    assert!(matches!(
        res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));
    assert!(dirty_dir.join(".git").exists());
}

#[cfg(unix)]
#[test]
fn cli_command_respects_cancellation_token() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();
    cancel.cancel();

    let item = CleanItem {
        id: "dev.docker_prune".to_string(),
        cleaner_id: "dev.docker".to_string(),
        label: "Docker Prune".to_string(),
        path: tmp.path().to_path_buf(),
        allowed_root: None,
        size_bytes: 0,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::CliCommand {
            program: "docker".to_string(),
            args: vec!["image".to_string(), "prune".to_string(), "-f".to_string()],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let res = guard.execute_clean(
        &[item],
        DeletionMode::Permanent,
        false,
        &inspector,
        None,
        &cancel,
    );
    assert!(matches!(res, Err(BroomieError::Cancelled)));
}

#[test]
fn elevated_clean_wrong_password_prevalidation_aborts_before_touching_any_files() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/elev");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let normal_file = cache_dir.join("normal.bin");
    std::fs::write(&normal_file, vec![1u8; 64]).expect("write");

    let paths = StandardPaths::for_home(home);
    let profile = fake_user_profile();
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("db");
    let inspector = MockProcessBackend::default();
    let runner = MockElevationRunner::new().with_expected_password("right-pass");

    let elev_item = CleanItem {
        id: "sys.elev".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "Journal".to_string(),
        path: PathBuf::from("/var/log/journal"),
        allowed_root: None,
        size_bytes: 2048,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "journalctl".to_string(),
            args: vec!["--vacuum-time=7d".to_string()],
        },
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "journalctl",
            &["--vacuum-time=7d"],
            "Vacuum journal",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let items = vec![
        make_file_item("norm", normal_file.clone(), Some(cache_dir), 64),
        elev_item,
    ];
    let cred = ElevationCredential::Password(ElevationPassword::new("wrong-pass".to_string()));
    let res = guard.execute_clean_elevated_with_progress(
        &items,
        DeletionMode::Permanent,
        false,
        &cred,
        &runner,
        &inspector,
        Some(&db),
        &CancellationToken::new(),
        None,
    );

    assert!(matches!(res, Err(BroomieError::ElevationAuthFailed(_))));
    assert_eq!(runner.validate_calls(), 1);
    assert!(runner.executed_commands().is_empty());
    assert!(normal_file.exists());
    assert!(db.list_audit_logs(20).expect("logs").is_empty());
}

#[test]
fn elevated_clean_mixed_batch_dry_run_active_guard_and_midbatch_failures() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/elev_mix");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let normal_file = cache_dir.join("normal.bin");
    std::fs::write(&normal_file, vec![2u8; 128]).expect("write");

    let paths = StandardPaths::for_home(home);
    let profile = fake_user_profile();
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let db = StorageDb::open_in_memory().expect("db");

    let live_pid = 4242;
    let inspector = MockProcessBackend::new(
        vec![ProcessInfo {
            pid: live_pid,
            ppid: Some(1),
            pgid: Some(live_pid),
            name: "apt-get".to_string(),
            cmd: vec!["apt-get".to_string()],
            exe: None,
            cwd: None,
            status: ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 1,
            run_time_secs: 10,
            listening_ports: Vec::new(),
        }],
        9999,
    );

    let elev_ok = CleanItem {
        id: "sys.elev.ok".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "Journal".to_string(),
        path: PathBuf::from("/var/log/journal"),
        allowed_root: None,
        size_bytes: 4096,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "journalctl".to_string(),
            args: vec!["--vacuum-time=7d".to_string()],
        },
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "journalctl",
            &["--vacuum-time=7d"],
            "Vacuum journal",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let elev_active = CleanItem {
        id: "sys.elev.active".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "Apt".to_string(),
        path: PathBuf::from("/var/cache/apt/archives"),
        allowed_root: None,
        size_bytes: 2048,
        file_count: 2,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::CliCommand {
            program: "apt-get".to_string(),
            args: vec!["clean".to_string()],
        },
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "apt-get",
            &["clean"],
            "Clean apt",
        ),
        active_pids: vec![live_pid],
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let elev_fail = CleanItem {
        id: "sys.elev.fail".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "Pacman".to_string(),
        path: PathBuf::from("/var/cache/pacman/pkg"),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::CliCommand {
            program: "pacman".to_string(),
            args: vec!["-Sc".to_string()],
        },
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "pacman",
            &["-Sc"],
            "Clean pacman",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let items = vec![
        make_file_item("norm", normal_file.clone(), Some(cache_dir), 128),
        elev_ok.clone(),
        elev_active,
        elev_fail,
    ];

    // 1. DryRun skips password validation & command execution even with wrong password
    let dry_runner = MockElevationRunner::new().with_expected_password("real-secret");
    let dry_summary = guard
        .execute_clean_elevated_with_progress(
            &items,
            DeletionMode::DryRun,
            false,
            &ElevationCredential::Password(ElevationPassword::new("wrong".to_string())),
            &dry_runner,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
            None,
        )
        .expect("dry run succeeds");
    assert_eq!(dry_runner.validate_calls(), 0);
    assert!(dry_runner.executed_commands().is_empty());
    assert_eq!(dry_summary.succeeded_count, 3);
    assert_eq!(dry_summary.skipped_count, 1);
    assert!(normal_file.exists());

    // 2. Real mixed batch with right password
    let runner = MockElevationRunner::new()
        .with_expected_password("real-secret")
        .with_fail_predicate(|plan| plan.target_program == "pacman");
    let progress_steps = std::sync::Mutex::new(Vec::new());
    let summary = guard
        .execute_clean_elevated_with_progress(
            &items,
            DeletionMode::Permanent,
            false,
            &ElevationCredential::Password(ElevationPassword::new("real-secret".to_string())),
            &runner,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
            Some(&|done, total, freed| {
                progress_steps
                    .lock()
                    .expect("lock")
                    .push((done, total, freed));
            }),
        )
        .expect("mixed elevated batch completes");

    assert_eq!(runner.validate_calls(), 1);
    assert_eq!(summary.succeeded_count, 2);
    assert_eq!(summary.skipped_count, 1);
    assert_eq!(summary.failed_count, 1);
    assert_eq!(summary.freed_bytes, 128 + 4096);
    assert_eq!(progress_steps.lock().expect("lock").len(), 4);
    assert!(!normal_file.exists());

    let executed = runner.executed_commands();
    assert_eq!(executed.len(), 2);
    assert_eq!(executed[0].0, "sudo");
    assert!(!format!("{executed:?}").contains("real-secret"));

    let logs = db.list_audit_logs(20).expect("logs");
    assert!(
        logs.iter()
            .any(|l| l.deletion_mode == "Elevated" && l.outcome == "Deleted")
    );
    assert!(
        logs.iter()
            .any(|l| l.deletion_mode == "Elevated" && l.outcome == "Failed")
    );
    assert!(logs.iter().all(|l| {
        l.error_msg
            .as_deref()
            .is_none_or(|m| !m.contains("real-secret"))
    }));

    // 3. Passwordless sudo with empty password skips validate_password
    let nopass_runner = MockElevationRunner::new().with_passwordless(true);
    let nopass_summary = guard
        .execute_clean_elevated_with_progress(
            std::slice::from_ref(&elev_ok),
            DeletionMode::Permanent,
            false,
            &ElevationCredential::Password(ElevationPassword::new(String::new())),
            &nopass_runner,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        )
        .expect("passwordless succeeds");
    assert_eq!(nopass_runner.validate_calls(), 0);
    assert_eq!(nopass_summary.succeeded_count, 1);

    // 4. Mid-batch AuthFailed immediately aborts remaining items
    let mid_auth_runner = MockElevationRunner::new()
        .with_expected_password("real-secret")
        .with_outcome_override(|plan| {
            (plan.target_program == "journalctl")
                .then(|| ElevationExecOutcome::AuthFailed("token expired".to_string()))
        });
    let mut second_elev = elev_ok.clone();
    second_elev.id = "sys.elev.second".to_string();
    second_elev.requires_elevation =
        ElevationPlan::for_command(&profile, "apt-get", &["clean"], "Clean apt");
    let abort_res = guard.execute_clean_elevated_with_progress(
        &[elev_ok, second_elev],
        DeletionMode::Permanent,
        false,
        &ElevationCredential::Password(ElevationPassword::new("real-secret".to_string())),
        &mid_auth_runner,
        &inspector,
        None,
        &CancellationToken::new(),
        None,
    );
    assert!(matches!(
        abort_res,
        Err(BroomieError::ElevationAuthFailed(_))
    ));
    assert_eq!(mid_auth_runner.executed_commands().len(), 1);
}

#[test]
fn sec04_hardlink_shred_preserves_target_and_multihop_dangling_symlinks_rejected() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_root = home.join(".cache/sec04");
    let keep_dir = tmp.path().join("keep");
    std::fs::create_dir_all(&cache_root).expect("mkdir cache");
    std::fs::create_dir_all(&keep_dir).expect("mkdir keep");

    let keep_file = keep_dir.join("precious.txt");
    let linked_cache_file = cache_root.join("hardlink.tmp");
    std::fs::write(&keep_file, b"PRECIOUS-HARDLINK-CONTENT").expect("write keep");
    std::fs::hard_link(&keep_file, &linked_cache_file).expect("hard_link");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    // Shredding a hardlinked file must unlink ONLY and NEVER overwrite the shared inode.
    let item = make_file_item(
        "hardlink-shred",
        linked_cache_file.clone(),
        Some(cache_root.clone()),
        25,
    );
    let summary = guard
        .execute_clean(
            &[item],
            DeletionMode::Shred,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("shred unlinks hardlink safely");
    assert_eq!(summary.succeeded_count, 1);
    assert!(!linked_cache_file.exists());
    assert_eq!(
        std::fs::read(&keep_file).expect("read keep"),
        b"PRECIOUS-HARDLINK-CONTENT"
    );

    // Windows \\.\ device path normalization is blocked.
    assert!(guard.is_protected_path(Path::new(r"\\.\C:\Windows\System32\drivers\etc\hosts")));
    assert!(guard.is_protected_path(Path::new(r"\\.\C:\")));
    #[cfg(windows)]
    assert!(guard.is_protected_path(Path::new(r"\\.\UNC\server\share\.git\config")));
    #[cfg(not(windows))]
    assert!(guard.is_protected_path(Path::new("//./UNC/server/share/.git/config")));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Multi-hop dangling symlink into /etc must fail with ProtectedPath.
        let hop2 = cache_root.join("hop2");
        let hop1 = cache_root.join("hop1");
        symlink(Path::new("/etc/nonexistent_sec04_probe"), &hop2).expect("hop2");
        symlink(&hop2, &hop1).expect("hop1");
        let err = guard
            .validate_path(&hop1, Some(&cache_root))
            .expect_err("multi-hop dangling symlink to /etc must be rejected");
        assert!(matches!(err, SafetyError::ProtectedPath { .. }));

        // Symlink cycle must fail cleanly with InvalidPath rather than hanging.
        let cyc_a = cache_root.join("cyc_a");
        let cyc_b = cache_root.join("cyc_b");
        symlink(&cyc_b, &cyc_a).expect("cyc_a");
        symlink(&cyc_a, &cyc_b).expect("cyc_b");
        let loop_err = guard
            .validate_path(&cyc_a, Some(&cache_root))
            .expect_err("symlink loop must be rejected");
        assert!(matches!(loop_err, SafetyError::InvalidPath { .. }));

        // Symlinked parent directory staying inside allowed_root (macOS /tmp -> private/tmp model)
        // must succeed in Permanent/Shred, while symlinked parent escaping allowed_root fails.
        let real_sub = cache_root.join("private_sub");
        let alias_sub = cache_root.join("tmp_alias");
        std::fs::create_dir_all(&real_sub).expect("mkdir real_sub");
        symlink(&real_sub, &alias_sub).expect("alias_sub");
        let alias_target = alias_sub.join("cleanable.bin");
        std::fs::write(&alias_target, b"alias-cleanable").expect("write alias_target");
        let alias_item = make_file_item(
            "alias-parent",
            alias_target.clone(),
            Some(cache_root.clone()),
            15,
        );
        let alias_sum = guard
            .execute_clean(
                &[alias_item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .expect("contained symlinked parent should succeed");
        assert_eq!(alias_sum.succeeded_count, 1);
        assert!(!alias_target.exists());
    }
}

#[test]
fn sec04_elevated_clean_refuses_trash_mode_and_plan_path_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/elev_sec04");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let safe_file = cache_dir.join("safe.tmp");
    std::fs::write(&safe_file, b"safe").expect("write safe");

    let paths = StandardPaths::for_home(home);
    let profile = fake_user_profile();
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    // 1. DeletionMode::Trash must refuse destructive elevated commands fail-closed.
    let elev_cmd = CleanItem {
        id: "elev.trash.refuse".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "Journal".to_string(),
        path: PathBuf::from("/var/log/journal"),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "journalctl".to_string(),
            args: vec!["--vacuum-time=7d".to_string()],
        },
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "journalctl",
            &["--vacuum-time=7d"],
            "Vacuum journal",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let trash_runner = MockElevationRunner::new().with_passwordless(true);
    let trash_sum = guard
        .execute_clean_elevated_with_progress(
            &[elev_cmd],
            DeletionMode::Trash,
            false,
            &ElevationCredential::NativePrompt,
            &trash_runner,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        )
        .expect("trash refusal completes batch");
    assert_eq!(trash_sum.succeeded_count, 0);
    assert_eq!(trash_sum.failed_count, 1);
    assert!(trash_runner.executed_commands().is_empty());

    // 2. Tampered ElevationPlan targeting /etc/passwd while item.path is safe must fail closed.
    let tampered = CleanItem {
        id: "elev.tampered".to_string(),
        cleaner_id: "test".to_string(),
        label: "Tampered".to_string(),
        path: safe_file.clone(),
        allowed_root: Some(cache_dir),
        size_bytes: 4,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "rm",
            &["-f", "/etc/passwd"],
            "Tampered delete",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let tampered_runner = MockElevationRunner::new().with_passwordless(true);
    let tampered_res = guard.execute_clean_elevated_with_progress(
        &[tampered],
        DeletionMode::Permanent,
        false,
        &ElevationCredential::NativePrompt,
        &tampered_runner,
        &inspector,
        None,
        &CancellationToken::new(),
        None,
    );
    assert!(matches!(
        tampered_res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));
    assert!(tampered_runner.executed_commands().is_empty());
    assert!(safe_file.exists());
}

#[tokio::test]
async fn sec04b_mixed_trash_batch_fails_closed_unless_explicitly_consented_and_real_backend_executes_coredump()
 {
    use broomie_core::{
        CoreBackend, CoreCommand, CoreEvent, DiagnosticCategory,
        ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE, RealCoreBackend, classify_clean_outcome_error,
        infer_diagnostic_category,
    };
    use std::sync::Arc;
    use tokio::sync::mpsc;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/mixed_elev");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let trash_dir = home.join(".local/share/Trash");
    std::fs::create_dir_all(&trash_dir).expect("mkdir trash");
    let user_file = cache_dir.join("user_cache.bin");
    std::fs::write(&user_file, b"user-cache-payload").expect("write user_file");

    let coredump_dir = tmp.path().join("var_lib_systemd_coredump");
    std::fs::create_dir_all(&coredump_dir).expect("mkdir coredump");
    let coredump_str = coredump_dir.to_string_lossy().into_owned();
    let find_args = vec![
        coredump_str.clone(),
        "-mindepth".to_string(),
        "1".to_string(),
        "-maxdepth".to_string(),
        "1".to_string(),
        "-type".to_string(),
        "f".to_string(),
        "-name".to_string(),
        "core.*".to_string(),
        "-delete".to_string(),
    ];
    let find_arg_refs: Vec<&str> = find_args.iter().map(String::as_str).collect();

    let paths = StandardPaths::for_home(home);
    let profile = fake_user_profile();
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    let user_item = make_file_item("user.cache", user_file.clone(), Some(cache_dir.clone()), 18);
    let coredump_item = CleanItem {
        id: "system.linux:coredump".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "systemd Coredump Files (core.*)".to_string(),
        path: coredump_dir.clone(),
        allowed_root: None,
        size_bytes: 4096,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "find".to_string(),
            args: find_args.clone(),
        },
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "find",
            &find_arg_refs,
            "Clear systemd coredump files",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    // 1. SafetyGuard unconsented Trash call still fails closed on coredump without calling ElevationRunner.
    let unconsented_runner = MockElevationRunner::new().with_passwordless(true);
    let unconsented = guard
        .execute_clean_elevated_with_progress(
            std::slice::from_ref(&coredump_item),
            DeletionMode::Trash,
            false,
            &ElevationCredential::NativePrompt,
            &unconsented_runner,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        )
        .expect("unconsented trash refusal completes");
    assert_eq!(unconsented.succeeded_count, 0);
    assert_eq!(unconsented.failed_count, 1);
    assert!(unconsented_runner.executed_commands().is_empty());
    let refusal_msg = unconsented.outcomes[0]
        .error
        .as_deref()
        .expect("refusal message");
    assert!(refusal_msg.starts_with("Refused elevated destructive command in Trash mode"));
    assert_eq!(
        classify_clean_outcome_error(refusal_msg),
        (
            DiagnosticCategory::Elevation,
            ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE
        )
    );
    assert_eq!(
        infer_diagnostic_category(
            "system.linux:coredump",
            refusal_msg,
            Some(&coredump_str),
            None
        ),
        DiagnosticCategory::Elevation
    );

    // 2. RealCoreBackend with explicit consent (`allow_permanent_for_elevated: true`):
    //    (a) Wrong password aborts upfront BEFORE trashing `user_file`!
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let runner = Arc::new(
        MockElevationRunner::new()
            .with_expected_password("hunter2")
            .with_passwordless(false),
    );
    let backend = RealCoreBackend::with_context(
        profile,
        paths,
        broomie_core::BroomieConfig::default(),
        Some(db),
    )
    .expect("real backend")
    .with_elevation_runner(runner.clone());

    let (tx_bad, _rx_bad) = mpsc::channel(16);
    let auth_err = backend
        .execute(
            CoreCommand::CleanItemsElevated {
                items: vec![user_item.clone(), coredump_item.clone()],
                mode: DeletionMode::Trash,
                allow_active: false,
                credential: ElevationCredential::Password(ElevationPassword::new(
                    "wrong".to_string(),
                )),
                allow_permanent_for_elevated: true,
            },
            tx_bad,
            CancellationToken::new(),
        )
        .await
        .expect_err("wrong password must abort before mutating user item");
    assert!(matches!(auth_err, BroomieError::ElevationAuthFailed(_)));
    assert!(
        user_file.exists(),
        "user file must remain untouched on upfront auth failure"
    );
    assert!(runner.executed_commands().is_empty());

    //    (b) Valid password moves user item to Trash AND executes coredump permanently (ok=2, fail=0).
    let (tx_ok, mut rx_ok) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::CleanItemsElevated {
                items: vec![user_item, coredump_item],
                mode: DeletionMode::Trash,
                allow_active: false,
                credential: ElevationCredential::Password(ElevationPassword::new(
                    "hunter2".to_string(),
                )),
                allow_permanent_for_elevated: true,
            },
            tx_ok,
            CancellationToken::new(),
        )
        .await
        .expect("consented mixed clean succeeds");
    let mut summary = None;
    while let Ok(ev) = rx_ok.try_recv() {
        if let CoreEvent::CleanCompleted(s) = ev {
            summary = Some(s);
        }
    }
    let summary = summary.expect("CleanCompleted");
    assert_eq!(summary.mode, DeletionMode::Trash);
    assert_eq!(summary.succeeded_count, 2);
    assert_eq!(summary.failed_count, 0);
    assert!(!user_file.exists(), "user file should have moved to Trash");
    assert_eq!(summary.trashed_totals(), (1, 18));
    assert!(
        summary
            .outcomes
            .iter()
            .any(|o| o.item_id == "user.cache" && o.outcome == "Trashed")
    );
    assert!(
        summary
            .outcomes
            .iter()
            .any(|o| o.item_id == "system.linux:coredump" && o.outcome == "Deleted")
    );
    assert_eq!(runner.executed_commands().len(), 1);
    assert!(
        runner.executed_commands()[0]
            .1
            .iter()
            .any(|arg| arg.contains(&coredump_str))
    );

    let (tx_logs, mut rx_logs) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ListAuditLogs { limit: 10 },
            tx_logs,
            CancellationToken::new(),
        )
        .await
        .expect("list audit logs");
    let audits = match rx_logs.try_recv().ok() {
        Some(CoreEvent::AuditLogsReady(logs)) => logs,
        other => panic!("expected AuditLogsReady, got {other:?}"),
    };
    assert!(
        audits
            .iter()
            .any(|a| a.cleaner_id == "challenger.safety" && a.deletion_mode == "Trash")
    );
    assert!(
        audits
            .iter()
            .any(|a| a.cleaner_id == "system.linux" && a.deletion_mode == "Elevated")
    );
}
