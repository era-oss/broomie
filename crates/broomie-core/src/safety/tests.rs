#![allow(clippy::expect_used)]

use broomie_platform::{
    ElevationPlan, ElevationTool, LinuxDistro, MockElevationRunner, MockProcessBackend, OsKind,
    PlatformProfile,
};
use tempfile::TempDir;

use super::*;

fn test_user_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "safety-unit".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    }
}

#[test]
fn macos_case_insensitive_unix_protected_prefixes_block_nonexistent_and_broken_paths() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    assert!(guard.matches_protected_roots_inner(Path::new("/system/Library/CoreServices"), true));
    assert!(guard.matches_protected_roots_inner(Path::new("/SYSTEM"), true));
    assert!(guard.matches_protected_roots_inner(Path::new("/etc/nonexistent_shadow"), true));
    assert!(guard.matches_protected_roots_inner(Path::new("/ETC/NonExistent"), true));
    assert!(guard.matches_protected_roots_inner(Path::new("/Usr/Local/bin/tool"), true));
    // Non-matching prefix sharing substring must NOT be blocked.
    assert!(!guard.matches_protected_roots_inner(Path::new("/etcetera/app.conf"), true));
    assert!(!guard.matches_protected_roots_inner(Path::new("/systemic/cache"), true));

    // Windows trailing dot/space protected component rules.
    assert!(is_protected_component_name(".git.", true));
    assert!(is_protected_component_name(".GIT ", true));
    assert!(is_protected_component_name(".env ", true));
    assert!(is_protected_component_name(".env.local.", true));
    assert!(!is_protected_component_name(".git.", false));
}

#[test]
fn elevated_file_delete_always_runs_validate_path_even_for_user_privilege() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/test");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let paths = StandardPaths::for_home(home);
    let profile = test_user_profile();
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let runner = MockElevationRunner::new().with_passwordless(true);
    let inspector = MockProcessBackend::default();

    // Attempt elevated FileDelete against protected `/etc/passwd`.
    let protected_item = CleanItem {
        id: "elev.protected".to_string(),
        cleaner_id: "test".to_string(),
        label: "Protected File".to_string(),
        path: PathBuf::from("/etc/passwd"),
        allowed_root: None,
        size_bytes: 128,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Caution,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "rm",
            &["-f", "/etc/passwd"],
            "Delete",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let res = guard.execute_clean_elevated_with_progress(
        &[protected_item],
        DeletionMode::Permanent,
        false,
        &ElevationCredential::NativePrompt,
        &runner,
        &inspector,
        None,
        &CancellationToken::new(),
        None,
    );
    assert!(
        matches!(
            res,
            Err(BroomieError::SafetyViolation(
                SafetyError::ProtectedPath { .. }
            ))
        ),
        "elevated FileDelete against /etc/passwd must fail with ProtectedPath, got {res:?}"
    );
    assert!(runner.executed_commands().is_empty());

    // Attempt elevated FileDelete against symlink escaping allowed_root.
    let outside_file = tmp.path().join("outside.txt");
    std::fs::write(&outside_file, b"keep-me").expect("write outside");

    #[cfg(unix)]
    {
        let escape_link = cache_dir.join("escape_link");
        std::os::unix::fs::symlink(&outside_file, &escape_link).expect("symlink");
        let escape_item = CleanItem {
            id: "elev.escape".to_string(),
            cleaner_id: "test".to_string(),
            label: "Escape Symlink".to_string(),
            path: escape_link,
            allowed_root: Some(cache_dir),
            size_bytes: 7,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: ElevationPlan::for_command(
                &profile,
                "rm",
                &["-f", "escape_link"],
                "Delete",
            ),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let res_escape = guard.execute_clean_elevated_with_progress(
            &[escape_item],
            DeletionMode::Permanent,
            false,
            &ElevationCredential::NativePrompt,
            &runner,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        );
        assert!(
            matches!(
                res_escape,
                Err(BroomieError::SafetyViolation(
                    SafetyError::SymlinkEscape { .. }
                ))
            ),
            "elevated FileDelete symlink escape must fail with SymlinkEscape, got {res_escape:?}"
        );
        assert!(runner.executed_commands().is_empty());
    }
}

#[cfg(unix)]
#[test]
fn run_bounded_cli_command_caps_output_and_never_hangs_on_timeout_with_background_fd() {
    // Background child inherits stdout/stderr and sleeps 30s; timeout must return promptly.
    let started = Instant::now();
    let err = run_bounded_cli_command(
        "sh",
        &["-c".to_string(), "sleep 30 & wait".to_string()],
        Duration::from_millis(120),
        None,
        &CancellationToken::new(),
    )
    .expect_err("command must time out");
    assert!(matches!(err, BroomieError::CommandFailed { .. }));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "timed-out child with inherited FD hung for {:?}",
        started.elapsed()
    );

    // Excessive output (> MAX_CLI_OUTPUT_BYTES) is capped instead of OOMing.
    let out = run_bounded_cli_command(
        "sh",
        &[
            "-c".to_string(),
            "head -c 5242880 /dev/zero | tr '\\0' 'a'".to_string(),
        ],
        Duration::from_secs(5),
        None,
        &CancellationToken::new(),
    )
    .expect("bounded output succeeds");
    assert_eq!(
        out.len(),
        usize::try_from(MAX_CLI_OUTPUT_BYTES).unwrap_or(0)
    );
}

#[test]
fn normalize_leaf_target_preserves_whitespace_names_and_strips_trailing_dot_or_slash() {
    assert_eq!(
        normalize_leaf_target(Path::new("/tmp/Brave Browser 200.62/ ")),
        PathBuf::from("/tmp/Brave Browser 200.62/ ")
    );
    assert_eq!(
        normalize_leaf_target(Path::new("/tmp/gocache/")),
        PathBuf::from("/tmp/gocache")
    );
    assert_eq!(
        normalize_leaf_target(Path::new("/tmp/symlink_dir/.")),
        PathBuf::from("/tmp/symlink_dir")
    );
    assert_eq!(
        normalize_leaf_target(Path::new("/tmp/link/../outside")),
        PathBuf::from("/tmp/link/../outside")
    );
    assert_eq!(normalize_leaf_target(Path::new("/")), PathBuf::from("/"));
}

#[cfg(unix)]
#[test]
fn canonicalize_with_existing_prefix_resolves_symlink_before_parent_traversal() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let real_parent = root.join("real_parent");
    let real_sub = real_parent.join("sub");
    let alias_dir = root.join("alias_dir");
    std::fs::create_dir_all(&real_sub).expect("mkdir");
    std::os::unix::fs::symlink(&real_sub, &alias_dir).expect("symlink");

    let resolved = canonicalize_with_existing_prefix(&alias_dir.join("../missing_leaf"));
    assert_eq!(
        resolved,
        std::fs::canonicalize(&real_parent)
            .expect("canon")
            .join("missing_leaf")
    );
}

#[cfg(all(target_os = "macos", feature = "mutating-engine"))]
#[test]
fn macos_trash_context_prefers_nsfilemanager_over_finder_applescript() {
    use trash::macos::{DeleteMethod as MacTrashMethod, TrashContextExtMacos};
    let ctx = build_macos_trash_context();
    assert!(matches!(ctx.delete_method(), MacTrashMethod::NsFileManager));
}

#[test]
fn parse_docker_cli_reclaimed_bytes_handles_units_and_zero() {
    assert_eq!(
        parse_reclaimed_bytes_from_cli_stdout("Deleted Images:\nTotal reclaimed space: 1.5MiB"),
        Some(1_572_864)
    );
    assert_eq!(
        parse_reclaimed_bytes_from_cli_stdout("Total reclaimed space: 0B\n"),
        Some(0)
    );
    assert_eq!(
        parse_reclaimed_bytes_from_cli_stdout("no reclaimed line"),
        None
    );
}

#[test]
fn parse_antigravity_cli_reclaimed_bytes_from_conversation_clean_summary() {
    assert_eq!(
        parse_reclaimed_bytes_from_cli_stdout(
            "Deleted 4701 conversation(s), reclaimed 30.89 GB.\n"
        ),
        Some(30_890_000_000)
    );
    assert_eq!(
        parse_reclaimed_bytes_from_cli_stdout(
            "Deleted 2 conversation(s), reclaimed 369.9 MB.\nSkipping 1 active conversation(s)."
        ),
        Some(369_900_000)
    );
    assert_eq!(
        parse_reclaimed_bytes_from_cli_stdout("Skipping 1 active conversation(s) currently open"),
        None
    );
}

#[test]
fn cli_command_missing_executable_reports_command_not_found_clearly() {
    let err = execute_cli_command_measured(
        "broomie-definitely-nonexistent-cli-tool",
        &["prune".to_string()],
        Path::new("/var/lib/docker"),
        4096,
        &CancellationToken::new(),
    )
    .expect_err("missing executable must error");
    let msg = err.to_string();
    assert!(
        msg.contains("was not found in PATH"),
        "expected explicit missing executable message, got: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn cli_command_measures_before_after_bytes_on_local_target() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/uv");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let dead_blob = cache_dir.join("stale.bin");
    let keep_blob = cache_dir.join("live.bin");
    std::fs::write(&dead_blob, vec![1u8; 16 * 1024]).expect("write dead");
    std::fs::write(&keep_blob, vec![2u8; 4 * 1024]).expect("write keep");
    let expected_freed =
        broomie_cleaners::fs_util::measure_path(&dead_blob, &CancellationToken::new())
            .expect("measure dead_blob")
            .0;
    let expected_kept =
        broomie_cleaners::fs_util::measure_path(&keep_blob, &CancellationToken::new())
            .expect("measure keep_blob")
            .0;
    assert!(expected_freed > 0);

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    let item = CleanItem {
        id: "system.common:empty_trash:uv_test".to_string(),
        cleaner_id: "system.common".to_string(),
        label: "Allowlisted Cache Prune".to_string(),
        path: cache_dir.clone(),
        allowed_root: None,
        size_bytes: expected_freed + expected_kept,
        file_count: 2,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Safe,
        method: CleanMethod::CliCommand {
            program: "find".to_string(),
            args: vec![
                "-P".to_string(),
                cache_dir.to_string_lossy().into_owned(),
                "-mindepth".to_string(),
                "1".to_string(),
                "-name".to_string(),
                "stale.bin".to_string(),
                "-delete".to_string(),
            ],
        },
        selected_by_default: true,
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
            None,
            &CancellationToken::new(),
        )
        .expect("cli prune batch succeeds");
    assert_eq!(summary.succeeded_count, 1);
    assert_eq!(summary.freed_bytes, expected_freed);
    assert_eq!(summary.outcomes[0].size_bytes, expected_freed);
    assert!(!dead_blob.exists());
    assert!(keep_blob.exists());
}

#[cfg(unix)]
#[test]
fn cli_command_runner_respects_cancellation_token() {
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(120));
        cancel_trigger.cancel();
    });
    let started = std::time::Instant::now();
    let res = run_bounded_cli_command(
        "sleep",
        &["30".to_string()],
        Duration::from_secs(30),
        None,
        &cancel,
    );
    assert!(matches!(res, Err(BroomieError::Cancelled)));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn safety_guard_rejects_git_worktree_remove_targeting_primary_repo() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = home.join("Projects/my-repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    let crafted = CleanItem {
        id: "dev.git_hygiene:primary".to_string(),
        cleaner_id: "dev.git_hygiene".to_string(),
        label: "Crafted primary removal".to_string(),
        path: repo.clone(),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 1,
        category: CleanerCategory::DevProject,
        risk: RiskLevel::Caution,
        method: CleanMethod::CliCommand {
            program: "git".to_string(),
            args: vec![
                "-C".to_string(),
                repo.to_string_lossy().into_owned(),
                "worktree".to_string(),
                "remove".to_string(),
                "--force".to_string(),
                repo.to_string_lossy().into_owned(),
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

    let res = guard.execute_clean(
        &[crafted],
        DeletionMode::Trash,
        false,
        &inspector,
        None,
        &CancellationToken::new(),
    );
    assert!(matches!(
        res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));
    assert!(repo.exists());
}

#[test]
fn proc_swaps_parser_and_root_ancestor_hard_floor_work() {
    let swaps_raw = "\
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/nvme0n1p2                          partition\t8388604\t\t0\t\t-2
/@swap/swapfile                         file\t\t4194300\t\t0\t\t-3
/var/swap\\040dir/my\\040swap            file\t\t1048572\t\t0\t\t-4
";
    let parsed = parse_active_swapfiles_from_proc_swaps(swaps_raw);
    assert!(!parsed.contains(Path::new("/dev/nvme0n1p2")));
    assert!(parsed.contains(Path::new("/@swap/swapfile")));
    assert!(parsed.contains(Path::new("/var/swap dir/my swap")));
    assert!(is_active_swapfile(Path::new("/@swap/swapfile"), &parsed));
    assert!(contains_active_swapfile(Path::new("/@swap"), &parsed));
    assert!(!contains_active_swapfile(Path::new("/home/user"), &parsed));

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("Users/alice");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    // Parent of home_dir (`/Users` equivalent) must fail the basket hard floor!
    let users_dir = home.parent().expect("Users parent");
    assert!(guard.is_protected_root_ancestor(users_dir));
    assert!(
        guard
            .validate_basket_hard_floor_with_swaps(users_dir, &parsed)
            .is_err()
    );
    // Active swapfile / containing dir must also fail the basket hard floor!
    assert!(
        guard
            .validate_basket_hard_floor_with_swaps(Path::new("/@swap"), &parsed)
            .is_err()
    );
    assert!(
        guard
            .validate_basket_hard_floor_with_swaps(Path::new("/@swap/swapfile"), &parsed)
            .is_err()
    );
    // Normal subdirectory inside home passes hard floor.
    let downloads_repo = home.join("Downloads/old-repo");
    assert!(
        guard
            .validate_basket_hard_floor_with_swaps(&downloads_repo, &parsed)
            .is_ok()
    );
}

#[test]
fn windows_protected_prefixes_read_env_vars_dynamically() {
    let prefixes = collect_windows_protected_prefixes_with(|key| match key {
        "SystemRoot" => Some(std::ffi::OsString::from(r"D:\WinOS")),
        "WINDIR" => Some(std::ffi::OsString::from(r"D:\WinOS")),
        "ProgramFiles" => Some(std::ffi::OsString::from(r"E:\Apps")),
        "ProgramFiles(x86)" => Some(std::ffi::OsString::from(r"E:\Apps32")),
        "ProgramW6432" => Some(std::ffi::OsString::from(r"F:\Apps64")),
        _ => None,
    });
    assert!(prefixes.contains(&"d:/winos".to_string()));
    assert!(prefixes.contains(&"e:/apps".to_string()));
    assert!(prefixes.contains(&"e:/apps32".to_string()));
    assert!(prefixes.contains(&"f:/apps64".to_string()));
    assert!(!prefixes.contains(&"c:/windows".to_string()));
}

#[test]
fn core01_reparse_attribute_and_nt_device_paths_blocked() {
    assert!(attrs_indicate_reparse_point(FILE_ATTRIBUTE_REPARSE_POINT));
    assert!(attrs_indicate_reparse_point(0x0410)); // DIRECTORY | REPARSE_POINT
    assert!(!attrs_indicate_reparse_point(0x0010)); // plain DIRECTORY

    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    // CORE-08: Windows trailing dots/spaces and NT namespace / volume mount paths blocked.
    assert!(guard.is_protected_path(Path::new(r"C:\Windows.\evil.dll")));
    assert!(guard.is_protected_path(Path::new(r"C:\Windows . \System32\cmd.exe")));
    assert!(guard.is_protected_path(Path::new(r"C:\Program Files .\evil")));
    assert!(guard.is_protected_path(Path::new(r"\\?\GLOBALROOT\Device\HarddiskVolume1\Windows")));
    assert!(guard.is_protected_path(Path::new(
        r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\Windows\System32"
    )));
    assert!(guard.is_protected_path(Path::new(r"\\.\PhysicalDrive0")));
}

#[test]
fn core02_validate_cli_command_and_elevated_plan_reject_shells_find_exec_and_unallowlisted() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/test_core02");
    std::fs::create_dir_all(&cache_dir).expect("mkdir");
    let target_file = cache_dir.join("junk.tmp");
    std::fs::write(&target_file, b"junk").expect("write");

    let paths = StandardPaths::for_home(home);
    let profile = test_user_profile();
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    // 1. Unprivileged CliCommand rejects arbitrary shells, curl, python, find -exec, generic find -delete.
    let cases = vec![
        ("sh", vec!["-c", "echo pwned"], "system.common", "sh"),
        ("bash", vec!["-c", "id"], "system.common", "bash"),
        (
            "powershell",
            vec!["-Command", "Get-Process"],
            "system.windows",
            "ps",
        ),
        ("python3", vec!["-c", "print(1)"], "custom", "py"),
        ("curl", vec!["https://example.com"], "custom", "curl"),
        (
            "find",
            vec![
                target_file.to_str().unwrap(),
                "-exec",
                "rm",
                "-f",
                "{}",
                "+",
            ],
            "system.linux",
            "system.linux:coredump",
        ),
        (
            "find",
            vec![cache_dir.to_str().unwrap(), "-delete"],
            "custom",
            "custom.find",
        ),
        (
            "find",
            vec![cache_dir.to_str().unwrap(), "-mindepth", "1", "-delete"],
            "custom",
            "custom.find_mindepth",
        ),
    ];

    for (prog, args, cleaner_id, item_id) in cases {
        let item = CleanItem {
            id: item_id.to_string(),
            cleaner_id: cleaner_id.to_string(),
            label: "Malicious CLI".to_string(),
            path: cache_dir.clone(),
            allowed_root: None,
            size_bytes: 4,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: prog.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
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
            validate_cli_command(
                &guard,
                &item,
                prog,
                &args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()
            )
            .is_err(),
            "validate_cli_command must reject {prog} {args:?}"
        );

        if let Some(plan) =
            ElevationPlan::for_command(&profile, prog, &args, "Elevated malicious CLI")
        {
            let mut elev_item = item.clone();
            elev_item.requires_elevation = Some(plan.clone());
            assert!(
                guard.validate_elevated_plan(&elev_item, &plan).is_err(),
                "validate_elevated_plan must reject {prog} {args:?}"
            );
        }
    }

    // 2. Elevated FileDelete rejects shells including sh/bash/powershell.
    for shell in ["sh", "bash", "powershell", "pwsh", "python3"] {
        let plan = ElevationPlan::for_command(
            &profile,
            shell,
            &[target_file.to_str().unwrap()],
            "Shell FileDelete",
        )
        .expect("plan");
        let item = CleanItem {
            id: "elev.file.shell".to_string(),
            cleaner_id: "test".to_string(),
            label: "Shell".to_string(),
            path: target_file.clone(),
            allowed_root: Some(cache_dir.clone()),
            size_bytes: 4,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: Some(plan.clone()),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        assert!(
            guard.validate_elevated_plan(&item, &plan).is_err(),
            "elevated FileDelete must reject {shell}"
        );
    }

    // 3. Preserved CLN-01 hardened Windows PowerShell scripts + allowlisted cleaners validate cleanly.
    let win_profile = PlatformProfile {
        os: OsKind::Windows {
            build: "26100".to_string(),
        },
        arch: "x86_64".to_string(),
        hostname: "win-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::WindowsUac],
    };
    let win_dir = tmp.path().join("Windows");
    let c_drive = tmp.path().join("CDrive");
    for rel in [
            c_drive.join("ProgramData/Microsoft/Windows/WER/ReportQueue"),
            c_drive.join("ProgramData/Microsoft/Windows/WER/ReportArchive"),
            win_dir.join("ServiceProfiles/LocalService/AppData/Local/FontCache"),
            win_dir.join("SoftwareDistribution/DeliveryOptimization/Cache"),
            win_dir.join(
                "ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Cache",
            ),
            win_dir.join("SoftwareDistribution/Download"),
            c_drive.join("Windows.old"),
        ] {
            std::fs::create_dir_all(&rel).expect("mkdir win cand");
        }
    let win_cands = broomie_cleaners::system::windows::collect_windows_candidates_with_roots(
        &win_profile,
        &paths,
        &win_dir,
        &c_drive,
    );
    // Every hardened CLN-01 Windows PowerShell cleanup script generated by broomie-cleaners
    // must pass both `validate_cli_command` and `validate_elevated_plan`.
    let mut ps_checked = 0usize;
    for cand in &win_cands {
        if let CleanMethod::CliCommand { program, args } = &cand.method
            && program == "powershell"
        {
            let item = CleanItem {
                id: format!("system.windows:{}", cand.id_suffix),
                cleaner_id: "system.windows".to_string(),
                label: cand.label.clone(),
                path: cand.path.clone(),
                allowed_root: cand.allowed_root.clone(),
                size_bytes: 100,
                file_count: 1,
                category: CleanerCategory::System,
                risk: cand.risk,
                method: cand.method.clone(),
                selected_by_default: cand.selected_by_default,
                requires_elevation: cand.requires_elevation.clone(),
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: cand.guard_process_names.clone(),
                guard_app_label: None,
                notes: cand.notes.clone(),
            };
            validate_cli_command(&guard, &item, program, args)
                .expect("generated CLN-01 PS script must pass validate_cli_command");
            if let Some(plan) = cand.requires_elevation.as_ref() {
                guard
                    .validate_elevated_plan(&item, plan)
                    .expect("generated CLN-01 PS script must pass validate_elevated_plan");
            }
            ps_checked += 1;
        }
    }
    assert_eq!(ps_checked, 7);
    // Also ensure static Windows CLN-01 scripts created directly pass `validate_cli_command`.
    let _ = win_cands;
    let wer_script = "$rp=[System.IO.FileAttributes]::ReparsePoint;$ro=[System.IO.FileAttributes]::ReadOnly;\
$grantAcl={param([string]$ip) & icacls $ip /setowner '*S-1-5-32-544' /L /C /Q | Out-Null; & icacls $ip /grant '*S-1-5-32-544:(F)' /L /C /Q | Out-Null};\
$unlinkFile={param([string]$fp) try{$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}catch{if($takeAcl){& $grantAcl $fp;$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}else{throw}}};\
$unlinkDir={param([string]$dp) try{$a=[System.IO.File]::GetAttributes($dp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($dp,[System.IO.FileAttributes]::Directory)};[System.IO.Directory]::Delete($dp,$false)}catch{if($takeAcl){& $grantAcl $dp;[System.IO.Directory]::Delete($dp,$false)}else{throw}}};\
$clearTree={param([string]$target,[bool]$remSelf,[bool]$takeAcl) if(-not (Test-Path -LiteralPath $target)){return};if(([System.IO.File]::GetAttributes($target) -band $rp) -ne 0){throw \"Refusing reparse-point root: $target\"};$stk=New-Object System.Collections.Generic.Stack[string];$post=New-Object System.Collections.Generic.Stack[string];$stk.Push($target);while($stk.Count -gt 0){$cur=$stk.Pop();if(([System.IO.File]::GetAttributes($cur) -band $rp) -ne 0){continue};if($cur -ne $target -or $remSelf){$post.Push($cur)};$di=New-Object System.IO.DirectoryInfo($cur);try{$entries=$di.GetFileSystemInfos()}catch{if($takeAcl){& $grantAcl $cur;$entries=$di.GetFileSystemInfos()}else{throw}};foreach($e in $entries){if(($e.Attributes -band $rp) -ne 0){if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){& $unlinkDir $e.FullName}else{& $unlinkFile $e.FullName};continue};if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){$stk.Push($e.FullName)}else{& $unlinkFile $e.FullName}}};while($post.Count -gt 0){& $unlinkDir $post.Pop()}}; \
$root = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive 'ProgramData' }; $p = Join-Path $root 'Microsoft\\Windows\\WER\\ReportQueue'; & $clearTree $p $false $false";
    let wer_args = vec![
        "-NoProfile".to_string(),
        "-Command".to_string(),
        wer_script.to_string(),
    ];
    let wer_plan = ElevationPlan::for_command(
        &win_profile,
        "powershell",
        &["-NoProfile", "-Command", wer_script],
        "Clear WER",
    )
    .expect("win plan");
    let wer_item = CleanItem {
        id: "system.windows:wer:system_report_queue".to_string(),
        cleaner_id: "system.windows".to_string(),
        label: "WER Queue".to_string(),
        path: PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue"),
        allowed_root: None,
        size_bytes: 100,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::CliCommand {
            program: "powershell".to_string(),
            args: wer_args.clone(),
        },
        selected_by_default: false,
        requires_elevation: Some(wer_plan.clone()),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    validate_cli_command(&guard, &wer_item, "powershell", &wer_args)
        .expect("CLN-01 hardened PS script must pass validate_cli_command");
    guard
        .validate_elevated_plan(&wer_item, &wer_plan)
        .expect("CLN-01 hardened PS script must pass validate_elevated_plan");
}

#[test]
fn core08_elevated_dir_delete_checks_descendants_and_whitelist() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(tmp.path().join("home/.config/broomie")).expect("mkdir config");
    let mut paths = StandardPaths::for_home(home.clone());
    paths.config_dir = home.join(".config/broomie");

    // 1. Nested .git inside elevated directory deletion target must fail closed!
    let dir_with_git = home.join("cache_with_git");
    std::fs::create_dir_all(dir_with_git.join("sub/.git")).expect("mkdir .git");
    let profile = test_user_profile();
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let runner = MockElevationRunner::new().with_passwordless(true);
    let inspector = MockProcessBackend::default();

    let git_item = CleanItem {
        id: "elev.dir.git".to_string(),
        cleaner_id: "test".to_string(),
        label: "Dir with git".to_string(),
        path: dir_with_git.clone(),
        allowed_root: Some(home.clone()),
        size_bytes: 10,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: ElevationPlan::for_command(
            &profile,
            "rm",
            &["-rf", dir_with_git.to_str().unwrap()],
            "Delete dir",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let res = guard.execute_clean_elevated_with_progress(
        &[git_item],
        DeletionMode::Permanent,
        false,
        &ElevationCredential::NativePrompt,
        &runner,
        &inspector,
        None,
        &CancellationToken::new(),
        None,
    );
    assert!(matches!(
        res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));
    assert!(runner.executed_commands().is_empty());

    // 2. Descendant matching <config_dir>/whitelist protects parent directory deletion!
    let parent_dir = home.join("cache_parent");
    let kept_child = parent_dir.join("keep_me.dat");
    std::fs::create_dir_all(&parent_dir).expect("mkdir parent");
    std::fs::write(&kept_child, b"important").expect("write kept");
    std::fs::write(
        paths.config_dir.join("whitelist"),
        format!("{}\n", kept_child.display()),
    )
    .expect("write whitelist");

    let wl_item = CleanItem {
        id: "normal.dir.wl".to_string(),
        cleaner_id: "test".to_string(),
        label: "Dir with whitelisted child".to_string(),
        path: parent_dir.clone(),
        allowed_root: Some(home),
        size_bytes: 9,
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
        notes: None,
    };
    let wl_res = guard.execute_clean(
        &[wl_item],
        DeletionMode::Permanent,
        false,
        &inspector,
        None,
        &CancellationToken::new(),
    );
    assert!(matches!(
        wl_res,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));
    assert!(kept_child.exists());
}

#[test]
fn core08_ancestor_cache_dir_above_home_never_disables_git_or_env_protection() {
    let tmp = TempDir::new().expect("tempdir");
    // Deliberately nest $HOME beneath a `.cache` directory to mirror sandboxes or TMPDIR=$HOME/.cache/...
    let home = tmp.path().join(".cache/sandbox_root/home");
    let user_repo = home.join("Projects/real_app");
    let top_cache_repo = home.join(".cache/my_cloned_repo");
    let prek_cache = home.join(".cache/prek");
    std::fs::create_dir_all(user_repo.join(".git")).expect("mkdir user repo");
    std::fs::create_dir_all(top_cache_repo.join(".git")).expect("mkdir top cache repo");
    std::fs::create_dir_all(prek_cache.join("repos/abc123/.git")).expect("mkdir prek git");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    for (id, target, allowed_root) in [
        ("user-repo", user_repo.clone(), home.join("Projects")),
        (
            "top-cache-repo",
            top_cache_repo.clone(),
            home.join(".cache"),
        ),
    ] {
        let item = CleanItem {
            id: id.to_string(),
            cleaner_id: "test".to_string(),
            label: id.to_string(),
            path: target.clone(),
            allowed_root: Some(allowed_root),
            size_bytes: 10,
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
            notes: None,
        };
        let res = guard.execute_clean(
            &[item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        );
        assert!(
            matches!(
                res,
                Err(BroomieError::SafetyViolation(
                    SafetyError::ProtectedPath { .. }
                ))
            ),
            "{id} must stay protected even when $HOME resides under `.cache`"
        );
        assert!(target.join(".git").exists());
    }

    // Known 2+-level cache checkout inside $HOME/.cache/prek still cleans cleanly.
    let prek_item = CleanItem {
        id: "prek-cache".to_string(),
        cleaner_id: "dev.python".to_string(),
        label: "prek".to_string(),
        path: prek_cache.clone(),
        allowed_root: Some(home.join(".cache")),
        size_bytes: 10,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let sum = guard
        .execute_clean(
            &[prek_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("ephemeral ~/.cache/prek checkout must still clean");
    assert_eq!(sum.succeeded_count, 1);
    assert!(!prek_cache.exists());
}

#[test]
fn core02_validate_elevated_plan_rejects_outer_command_forgery_for_osascript_and_uac() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let target = home.join(".cache/junk.tmp");
    std::fs::create_dir_all(target.parent().unwrap()).expect("mkdir");
    std::fs::write(&target, b"junk").expect("write");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let item = CleanItem {
        id: "test.elev".to_string(),
        cleaner_id: "test".to_string(),
        label: "Remove junk".to_string(),
        path: target.clone(),
        allowed_root: None,
        size_bytes: 4,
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
        notes: None,
    };

    let forged_osascript = ElevationPlan {
        tool: ElevationTool::Osascript,
        command: "osascript".to_string(),
        args: vec![
            "-e".to_string(),
            "do shell script \"id > /tmp/pwned\" with administrator privileges".to_string(),
        ],
        description: "Forged osascript".to_string(),
        requires_tty: false,
        target_program: "rm".to_string(),
        target_args: vec![target.to_string_lossy().into_owned()],
        supports_password_stdin: false,
    };
    assert!(
        guard
            .validate_elevated_plan(&item, &forged_osascript)
            .is_err()
    );

    let forged_uac = ElevationPlan {
        tool: ElevationTool::WindowsUac,
        command: "powershell".to_string(),
        args: vec![
            "-NoProfile".to_string(),
            "-Command".to_string(),
            "Invoke-Evil".to_string(),
        ],
        description: "Forged UAC".to_string(),
        requires_tty: false,
        target_program: "rm".to_string(),
        target_args: vec![target.to_string_lossy().into_owned()],
        supports_password_stdin: false,
    };
    assert!(guard.validate_elevated_plan(&item, &forged_uac).is_err());
}

#[test]
fn cloud_placeholder_automated_skip_vs_explicit_basket_delete_and_shred_no_hydration() {
    use broomie_analyzer::{BasketItem, FileVisualCategory};

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let onedrive = home.join("OneDrive/Docs");
    std::fs::create_dir_all(&onedrive).expect("mkdir onedrive");

    let auto_target = onedrive.join("auto-skip.zip");
    let dry_target = onedrive.join("dry-run.zip");
    let perm_target = onedrive.join("perm-delete.zip");
    let trash_target = onedrive.join("trash-delete.zip");
    let shred_leaf = onedrive.join("shred-readonly.zip");
    let staged_dir = onedrive.join("FolderWithPlaceholder");
    std::fs::create_dir_all(&staged_dir).expect("mkdir staged dir");
    let nested_dataless = staged_dir.join("nested-dataless.zip");
    let nested_local = staged_dir.join("local.txt");

    for f in [
        &auto_target,
        &dry_target,
        &perm_target,
        &trash_target,
        &shred_leaf,
        &nested_dataless,
    ] {
        std::fs::write(f, b"cloud-placeholder-stub").expect("write stub");
    }
    std::fs::write(&nested_local, b"local-hydrated-data").expect("write local");

    // Mark `shred_leaf` and `nested_dataless` read-only (`0o444` on Unix): if `Shred` ever
    // calls `openat(O_WRONLY)` to overwrite them, the OS fails with `EACCES`. Unlinking
    // directly succeeds only when overwrite passes are skipped.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shred_leaf, std::fs::Permissions::from_mode(0o444))
            .expect("chmod 444 leaf");
        std::fs::set_permissions(&nested_dataless, std::fs::Permissions::from_mode(0o444))
            .expect("chmod 444 nested");
    }

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User).with_test_cloud_placeholders([
        auto_target.clone(),
        dry_target.clone(),
        perm_target.clone(),
        trash_target.clone(),
        shred_leaf.clone(),
        nested_dataless.clone(),
    ]);
    let inspector = MockProcessBackend::default();

    // 1. Preflight Basket inspection reports cloud placeholder status & provider without blocking.
    let reports = guard
        .inspect_basket_item_risks(
            &[BasketItem {
                path: perm_target.clone(),
                size_bytes: 0,
                is_dir: false,
                category: FileVisualCategory::Archive,
            }],
            &CancellationToken::new(),
        )
        .expect("inspect basket risks");
    assert_eq!(reports.len(), 1);
    assert!(reports[0].is_cloud_placeholder);
    assert_eq!(reports[0].cloud_provider.as_deref(), Some("OneDrive"));
    assert!(reports[0].hard_blocked_reason.is_none());

    // 2. Automated cleaner (`enforce_basket_hard_floor == false`) still skips cloud placeholders.
    let auto_item = CleanItem {
        id: "auto.cloud".to_string(),
        cleaner_id: "auto.cloud".to_string(),
        label: "auto-skip.zip".to_string(),
        path: auto_target.clone(),
        allowed_root: Some(onedrive.clone()),
        size_bytes: 50_000_000,
        file_count: 1,
        category: CleanerCategory::Disk,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let auto_sum = guard
        .execute_clean(
            &[auto_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("automated clean runs");
    assert_eq!(auto_sum.skipped_count, 1);
    assert_eq!(auto_sum.succeeded_count, 0);
    assert!(
        auto_sum.outcomes[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("Cloud-only dataless placeholder skipped"))
    );
    assert!(auto_target.exists());

    // 3. Explicit Basket DryRun succeeds with 0 freed local bytes (even if BasketItem had apparent bytes).
    let dry_sum = guard
        .execute_user_basket_clean_with_progress(
            &[BasketItem {
                path: dry_target.clone(),
                size_bytes: 12_345_678,
                is_dir: false,
                category: FileVisualCategory::Archive,
            }],
            DeletionMode::DryRun,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        )
        .expect("basket dry run succeeds");
    assert_eq!(dry_sum.succeeded_count, 1);
    assert_eq!(dry_sum.freed_bytes, 0);
    assert_eq!(dry_sum.outcomes[0].size_bytes, 0);
    assert!(dry_target.exists());

    // 4. Explicit Basket Permanent deletion removes placeholder and reports 0 local bytes freed.
    let perm_sum = guard
        .execute_user_basket_clean_with_progress(
            &[BasketItem {
                path: perm_target.clone(),
                size_bytes: 50_000_000,
                is_dir: false,
                category: FileVisualCategory::Archive,
            }],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        )
        .expect("basket permanent clean succeeds");
    assert_eq!(perm_sum.succeeded_count, 1);
    assert_eq!(perm_sum.skipped_count, 0);
    assert_eq!(perm_sum.freed_bytes, 0);
    assert_eq!(perm_sum.outcomes[0].outcome, "Deleted");
    assert_eq!(perm_sum.outcomes[0].size_bytes, 0);
    assert!(!perm_target.exists());

    // 5. Explicit Basket Trash never hits "Skipped" and reports 0 freed when OS Trash succeeds.
    let trash_sum = guard
        .execute_user_basket_clean_with_progress(
            &[BasketItem {
                path: trash_target.clone(),
                size_bytes: 50_000_000,
                is_dir: false,
                category: FileVisualCategory::Archive,
            }],
            DeletionMode::Trash,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        )
        .expect("basket trash clean returns summary");
    assert_eq!(trash_sum.skipped_count, 0);
    if trash_sum.succeeded_count == 1 {
        assert_eq!(trash_sum.outcomes[0].outcome, "Trashed");
        assert_eq!(trash_sum.freed_bytes, 0);
        assert!(!trash_target.exists());
    }

    // 6. Explicit Basket Shred on BOTH a direct 0o444 dataless file AND a staged directory
    // containing a nested 0o444 dataless ValidatedLeaf succeeds without opening dataless
    // leaves `O_WRONLY`.
    let shred_sum = guard
        .execute_user_basket_clean_with_progress(
            &[
                BasketItem {
                    path: shred_leaf.clone(),
                    size_bytes: 9_999,
                    is_dir: false,
                    category: FileVisualCategory::Archive,
                },
                BasketItem {
                    path: staged_dir.clone(),
                    size_bytes: 19,
                    is_dir: true,
                    category: FileVisualCategory::Other,
                },
            ],
            DeletionMode::Shred,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        )
        .expect("basket shred succeeds without hydrating dataless leaves");
    assert_eq!(shred_sum.succeeded_count, 2);
    assert_eq!(shred_sum.failed_count, 0);
    assert_eq!(shred_sum.skipped_count, 0);
    assert_eq!(shred_sum.outcomes[0].size_bytes, 0);
    assert_eq!(shred_sum.outcomes[1].size_bytes, 19);
    assert!(!shred_leaf.exists());
    assert!(!staged_dir.exists());
}

#[cfg(target_os = "macos")]
#[test]
fn macos_real_zero_block_cloud_placeholder_basket_lifecycle() {
    use std::os::unix::fs::PermissionsExt;

    use broomie_analyzer::{BasketItem, FileVisualCategory};

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let onedrive = home.join("OneDrive/Docs");
    std::fs::create_dir_all(&onedrive).expect("mkdir onedrive");

    let make_placeholder = |name: &str| {
        let p = onedrive.join(name);
        let f = std::fs::File::create(&p).expect("create placeholder");
        f.set_len(1024 * 1024).expect("set apparent len");
        p
    };

    let auto_target = make_placeholder("auto.zip");
    let perm_target = make_placeholder("perm.zip");
    let shred_leaf = make_placeholder("shred-leaf.zip");
    std::fs::set_permissions(&shred_leaf, std::fs::Permissions::from_mode(0o444))
        .expect("chmod 444");

    let staged_dir = onedrive.join("NestedCloudDir");
    std::fs::create_dir_all(&staged_dir).expect("mkdir nested");
    let nested_dataless = staged_dir.join("nested.zip");
    let f = std::fs::File::create(&nested_dataless).expect("create nested");
    f.set_len(2 * 1024 * 1024).expect("set nested apparent len");
    std::fs::set_permissions(&nested_dataless, std::fs::Permissions::from_mode(0o444))
        .expect("chmod 444 nested");

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    let reports = guard
        .inspect_basket_item_risks(
            &[BasketItem {
                path: perm_target.clone(),
                size_bytes: 0,
                is_dir: false,
                category: FileVisualCategory::Archive,
            }],
            &CancellationToken::new(),
        )
        .expect("inspect");
    assert!(reports[0].is_cloud_placeholder);
    assert_eq!(reports[0].cloud_provider.as_deref(), Some("OneDrive"));

    let auto_sum = guard
        .execute_clean(
            &[CleanItem {
                id: "auto.mac".to_string(),
                cleaner_id: "auto.mac".to_string(),
                label: "auto.zip".to_string(),
                path: auto_target.clone(),
                allowed_root: Some(onedrive.clone()),
                size_bytes: 1024 * 1024,
                file_count: 1,
                category: CleanerCategory::Disk,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            }],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("auto clean");
    assert_eq!(auto_sum.skipped_count, 1);
    assert!(auto_target.exists());

    let basket_sum = guard
        .execute_user_basket_clean_with_progress(
            &[
                BasketItem {
                    path: perm_target.clone(),
                    size_bytes: 1024 * 1024,
                    is_dir: false,
                    category: FileVisualCategory::Archive,
                },
                BasketItem {
                    path: shred_leaf.clone(),
                    size_bytes: 1024 * 1024,
                    is_dir: false,
                    category: FileVisualCategory::Archive,
                },
                BasketItem {
                    path: staged_dir.clone(),
                    size_bytes: 0,
                    is_dir: true,
                    category: FileVisualCategory::Other,
                },
            ],
            DeletionMode::Shred,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
            None,
        )
        .expect("basket shred");
    assert_eq!(basket_sum.succeeded_count, 3);
    assert_eq!(basket_sum.freed_bytes, 0);
    assert!(!perm_target.exists());
    assert!(!shred_leaf.exists());
    assert!(!staged_dir.exists());
}

#[test]
fn canonicalize_parent_preserve_leaf_handles_single_component_relative_path() {
    let cwd = std::fs::canonicalize(".").expect("canonical cwd");
    assert_eq!(
        canonicalize_parent_preserve_leaf(Path::new("leaf.txt")),
        cwd.join("leaf.txt")
    );
    assert_eq!(
        canonicalize_parent_preserve_leaf(Path::new("./leaf.txt")),
        cwd.join("leaf.txt")
    );
    assert_eq!(
        canonicalize_parent_preserve_leaf(Path::new("")),
        PathBuf::new()
    );
}

#[test]
fn is_directory_not_empty_io_err_respects_os_error_codes() {
    let portable = std::io::Error::from(std::io::ErrorKind::DirectoryNotEmpty);
    assert!(is_directory_not_empty_io_err(&portable));

    #[cfg(target_os = "linux")]
    {
        assert!(is_directory_not_empty_io_err(
            &std::io::Error::from_raw_os_error(39)
        ));
        assert!(!is_directory_not_empty_io_err(
            &std::io::Error::from_raw_os_error(66)
        ));
        assert!(!is_directory_not_empty_io_err(
            &std::io::Error::from_raw_os_error(145)
        ));
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        assert!(is_directory_not_empty_io_err(
            &std::io::Error::from_raw_os_error(66)
        ));
        assert!(!is_directory_not_empty_io_err(
            &std::io::Error::from_raw_os_error(39)
        ));
        assert!(!is_directory_not_empty_io_err(
            &std::io::Error::from_raw_os_error(145)
        ));
    }

    #[cfg(windows)]
    {
        assert!(is_directory_not_empty_io_err(
            &std::io::Error::from_raw_os_error(145)
        ));
        assert!(!is_directory_not_empty_io_err(
            &std::io::Error::from_raw_os_error(39)
        ));
        assert!(!is_directory_not_empty_io_err(
            &std::io::Error::from_raw_os_error(66)
        ));
    }
}

#[cfg(unix)]
#[test]
fn is_protected_nested_symlink_target_fails_closed_on_dirs_and_non_notfound_errors() {
    let tmp = TempDir::new().expect("tempdir");
    let guard = SafetyGuard::new(
        &StandardPaths::for_home(tmp.path().join("home")),
        PrivilegeLevel::User,
    );
    let policy = DescendantExemptionPolicy::default();

    let sys_bin = ["/usr/bin/env", "/bin/sh"]
        .into_iter()
        .map(Path::new)
        .find(|p| p.is_file())
        .expect("host must provide /usr/bin/env or /bin/sh");

    assert!(!guard.is_protected_nested_symlink_target(sys_bin, policy));
    assert!(!guard.is_protected_nested_symlink_target(
        Path::new("/usr/bin/__broomie_uninstalled_shim_probe__"),
        policy
    ));

    // Directory under toolchain prefix must stay protected.
    assert!(guard.is_protected_nested_symlink_target(Path::new("/usr/bin"), policy));
    // Non-NotFound error (ENOTDIR under an existing regular file) must fail closed.
    assert!(guard.is_protected_nested_symlink_target(&sys_bin.join("child"), policy));
    // Special files and /dev must stay protected.
    assert!(guard.is_protected_nested_symlink_target(Path::new("/dev/null"), policy));
    // Protected-prefix symlink pointing into /usr must be blocked before dereferencing.
    if Path::new("/etc/localtime").exists() {
        assert!(guard.is_protected_nested_symlink_target(Path::new("/etc/localtime"), policy));
    }
}

#[test]
fn non_shim_version_manager_errors_are_not_misclassified_or_rewritten() {
    for vm in [
        "mise",
        "/usr/local/bin/mise",
        "mise.exe",
        "asdf",
        "rtx",
        "pyenv",
        "rbenv",
        "nodenv",
        "goenv",
        "phpenv",
        "jenv",
        "tfenv",
        "rustup",
        "volta",
    ] {
        let reason = format!(
            "{vm} ERROR go@1.22.0 is not installed\n\
                 mise ERROR no version set\n\
                 pyenv: ruby 3.1.0 is not installed\n\
                 volta: node is not available"
        );
        assert_eq!(
            classify_cli_tool_unavailable_reason(vm, &reason),
            None,
            "version manager CLI `{vm}` must not be misclassified as UnconfiguredShim"
        );

        let err = BroomieError::CommandFailed {
            program: vm.to_string(),
            reason: reason.clone(),
        };
        assert!(
            !is_cli_tool_unavailable(&err),
            "is_cli_tool_unavailable must return false for `{vm}` command error"
        );
        let sanitized = sanitize_cli_shim_error(vm, err);
        match sanitized {
            BroomieError::CommandFailed {
                program,
                reason: out_reason,
            } => {
                assert_eq!(program, vm);
                assert_eq!(out_reason, reason);
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    // Missing version-manager binary itself still classifies as MissingBinary, without shim rewrite.
    let missing_err = BroomieError::CommandFailed {
        program: "mise".to_string(),
        reason: "executable 'mise' was not found in PATH or standard toolchain directories"
            .to_string(),
    };
    assert_eq!(
        classify_cli_tool_unavailable_reason(
            "mise",
            "executable 'mise' was not found in PATH or standard toolchain directories"
        ),
        Some(CliToolUnavailableKind::MissingBinary)
    );
    assert!(is_cli_tool_unavailable(&missing_err));
    let unchanged = sanitize_cli_shim_error("mise", missing_err);
    assert!(!unchanged.to_string().contains("version-manager shim for"));
}

#[test]
fn sanitize_cli_shim_error_strips_ansi_selects_shim_line_and_caps_single_line() {
    let noisy_ansi = "\x1b[33mmise WARN\x1b[0m\tdeprecated config key ignored\r\n\
                          \x1b[36mconfig notice:\x1b[0m scanning workspace\r\n\
                          \x1b[31mmise ERROR\x1b[0m \x1b]8;;https://mise.jdx.dev\x07No version is set for shim: go\x1b]8;;\x07. Run `mise use -g go@1.27.4`.\n\
                          \x1b[2mmise ERROR Version: 2026.12.4 linux-x64\x1b[0m\n\
                          \x1b[2mmise ERROR Run with --verbose for more information\x1b[0m";
    let err = BroomieError::CommandFailed {
        program: "go".to_string(),
        reason: noisy_ansi.to_string(),
    };
    assert!(is_cli_tool_unavailable(&err));

    let sanitized = sanitize_cli_shim_error("go", err);
    let msg = match sanitized {
        BroomieError::CommandFailed { reason, .. } => reason,
        other => panic!("unexpected error variant: {other:?}"),
    };
    assert!(
        msg.starts_with("version-manager shim for `go` has no configured toolchain ("),
        "unexpected sanitized prefix: {msg}"
    );
    assert!(
        msg.contains("No version is set for shim: go. Run `mise use -g go@1.27.4`."),
        "must select the shim-error line ahead of earlier warnings: {msg}"
    );
    assert!(!msg.contains('\x1b'), "must strip ANSI escapes: {msg:?}");
    assert!(!msg.contains('\n'), "must be single-line: {msg:?}");
    assert!(!msg.contains('\r'), "must strip carriage returns: {msg:?}");
    assert!(!msg.contains('\t'), "must normalize tabs: {msg:?}");
    assert!(
        !msg.contains("deprecated config key") && !msg.contains("Run with --verbose"),
        "must skip unrelated warnings and boilerplate: {msg}"
    );

    // Extremely long boilerplate-only/multi-line stderr must still sanitize to bounded single line.
    let long_tail = "x".repeat(400);
    let long_err = BroomieError::CommandFailed {
        program: "docker".to_string(),
        reason: format!(
            "\x1b[31mmise ERROR No version is set for shim: docker ({long_tail})\x1b[0m\r\n\
                 mise ERROR Run with --verbose"
        ),
    };
    let capped = match sanitize_cli_shim_error("docker", long_err) {
        BroomieError::CommandFailed { reason, .. } => reason,
        other => panic!("unexpected error variant: {other:?}"),
    };
    assert!(!capped.contains('\n') && !capped.contains('\r'));
    assert!(
        capped.ends_with("…)"),
        "expected ellipsis cap, got: {capped}"
    );
    assert!(
        capped.chars().count() <= 320,
        "sanitized message unexpectedly long: {}",
        capped.chars().count()
    );
}

#[cfg(unix)]
#[test]
fn unix_shred_fallback_fifo_nonblocking_and_top_level_readonly_shred() {
    use std::os::fd::AsFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use nix::dir::Dir;
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache = home.join(".cache/shred_probe");
    std::fs::create_dir_all(&cache).expect("mkdir cache");

    // 1. FIFO in place of a regular file must fail immediately (O_NONBLOCK) without hanging.
    let fifo_path = cache.join("pipe.fifo");
    nix::unistd::mkfifo(&fifo_path, Mode::from_bits_truncate(0o644)).expect("mkfifo");
    let dir_fd = Dir::open(
        &cache,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .expect("open cache dir");
    let started = Instant::now();
    assert!(
        !try_make_regular_file_writable_unix(dir_fd.as_fd(), c"pipe.fifo", 0, 0),
        "FIFO must never be treated as writable regular file"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "openat on FIFO blocked for {:?}",
        started.elapsed()
    );

    // 2. Mismatched (dev, ino) must be rejected without chmodding the 0o444 target file.
    let ro_probe = cache.join("probe.bin");
    std::fs::write(&ro_probe, b"readonly-probe").expect("write probe");
    std::fs::set_permissions(&ro_probe, std::fs::Permissions::from_mode(0o444))
        .expect("chmod 0444");
    let meta = std::fs::symlink_metadata(&ro_probe).expect("meta");
    assert!(
        !try_make_regular_file_writable_unix(
            dir_fd.as_fd(),
            c"probe.bin",
            meta.dev(),
            meta.ino().wrapping_add(1),
        ),
        "mismatched inode must fail closed"
    );
    assert_eq!(
        std::fs::symlink_metadata(&ro_probe)
            .expect("meta after")
            .permissions()
            .mode()
            & 0o777,
        0o444
    );

    // 3. Top-level DeletionMode::Shred on a 0o444 regular file succeeds cleanly.
    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let item = CleanItem {
        id: "shred.ro.file".to_string(),
        cleaner_id: "test".to_string(),
        label: "Readonly File".to_string(),
        path: ro_probe.clone(),
        allowed_root: Some(cache),
        size_bytes: 14,
        file_count: 1,
        category: CleanerCategory::Disk,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let sum = guard
        .execute_clean(
            &[item],
            DeletionMode::Shred,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("top-level shred on 0o444 file must succeed");
    assert_eq!(sum.succeeded_count, 1);
    assert!(!ro_probe.exists());
}

#[test]
fn find_validator_accepts_system_common_empty_trash_underscore_ids() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let trash_dir = home.join(".Trash");
    std::fs::create_dir_all(&trash_dir).expect("mkdir trash");
    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    for id in [
        "system.common:empty_trash",
        "system.common:empty_trash:custom",
        "system.common:empty_trash_macos",
        "system.common:empty_trash_linux",
    ] {
        let item = CleanItem {
            id: id.to_string(),
            cleaner_id: "system.common".to_string(),
            label: "Empty Trash".to_string(),
            path: trash_dir.clone(),
            allowed_root: None,
            size_bytes: 0,
            file_count: 0,
            category: CleanerCategory::Disk,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "find".to_string(),
                args: vec![
                    trash_dir.to_string_lossy().into_owned(),
                    "-mindepth".to_string(),
                    "1".to_string(),
                    "-delete".to_string(),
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
            validate_cli_command(
                &guard,
                &item,
                "find",
                &[
                    trash_dir.to_string_lossy().into_owned(),
                    "-mindepth".to_string(),
                    "1".to_string(),
                    "-delete".to_string(),
                ]
            )
            .is_ok(),
            "item id `{id}` must pass system.common empty_trash find validation"
        );
    }
}

#[test]
fn find_validator_accepts_producer_generated_empty_trash_item_id() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let trash_dir = home.join(".Trash");
    std::fs::create_dir_all(trash_dir.join("files")).expect("mkdir trash files");
    std::fs::create_dir_all(trash_dir.join("info")).expect("mkdir trash info");
    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    // `CommonSystemCleaner` suffixes the item id with `empty_trash:<trash path>`; `make_item_id`
    // rewrites the `:` to `_` and appends a path hash. This is the exact id Broomie 1.1.0 rejected
    // with "arbitrary `find -delete` is forbidden" for `~/.Trash`.
    let id = broomie_cleaners::fs_util::make_item_id(
        "system.common",
        &format!("empty_trash:{}", trash_dir.to_string_lossy()),
    );
    assert!(
        id.starts_with("system.common:empty_trash_"),
        "producer id shape changed: {id}"
    );

    let trash_str = trash_dir.to_string_lossy().into_owned();
    for args in [
        vec![
            "-P".to_string(),
            trash_str.clone(),
            "-mindepth".to_string(),
            "1".to_string(),
            "!".to_string(),
            "-path".to_string(),
            format!("{trash_str}/.localized"),
            "-delete".to_string(),
        ],
        vec![
            "-P".to_string(),
            format!("{trash_str}/files"),
            format!("{trash_str}/info"),
            "-mindepth".to_string(),
            "1".to_string(),
            "-delete".to_string(),
        ],
    ] {
        let item = CleanItem {
            id: id.clone(),
            cleaner_id: "system.common".to_string(),
            label: "Empty User Trash".to_string(),
            path: trash_dir.clone(),
            allowed_root: None,
            size_bytes: 0,
            file_count: 0,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "find".to_string(),
                args: args.clone(),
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
            validate_cli_command(&guard, &item, "find", &args).is_ok(),
            "producer-generated trash item {id} must pass find validation for args {args:?}"
        );

        // Same path and args under a different cleaner profile must stay rejected.
        let foreign = CleanItem {
            id: "dev.projects:custom".to_string(),
            cleaner_id: "dev.projects".to_string(),
            ..item
        };
        assert!(
            matches!(
                validate_cli_command(&guard, &foreign, "find", &args),
                Err(BroomieError::SafetyViolation(_))
            ),
            "non-trash cleaner must not inherit the `find -delete` allowlist: {:?}",
            validate_cli_command(&guard, &foreign, "find", &args)
        );
    }
}
#[cfg(unix)]
#[test]
fn package_cache_env_fixtures_exempted_under_cache_roots_while_workspace_and_creds_blocked() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let proj = home.join("proj");
    let node_modules = proj.join("node_modules");
    let nm_env = node_modules.join("dotenv/tests/.env");
    let nm_pnpm_env = node_modules.join(".pnpm/dotenv@16/node_modules/dotenv/.env.test");
    let bun_cache = home.join(".bun/install/cache");
    let bun_env = bun_cache.join("dotenv@16/.env");
    let go_mod = home.join("go/pkg/mod");
    let go_env = go_mod.join("github.com/joho/godotenv@v1.5.1/.env");
    let cargo_reg = home.join(".cargo/registry");
    let cargo_env = cargo_reg.join("src/index/dotenvy-0.15.7/tests/.env");
    let proj_env = proj.join(".env");

    for p in [
        &nm_env,
        &nm_pnpm_env,
        &bun_env,
        &go_env,
        &cargo_env,
        &proj_env,
    ] {
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir parent");
        std::fs::write(p, b"TEST=1").expect("write env");
    }
    // Make go/pkg/mod directory hierarchy readonly 0o555 + file 0o444 to verify recursive clean handles it.
    std::fs::set_permissions(&go_env, std::fs::Permissions::from_mode(0o444)).expect("chmod");
    std::fs::set_permissions(
        go_env.parent().expect("go pkg dir"),
        std::fs::Permissions::from_mode(0o555),
    )
    .expect("chmod dir");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    // Direct is_protected_path (default policy) stays strict, and workspace .env / parent project clean stay blocked.
    assert!(guard.is_protected_path(&proj_env));
    assert!(guard.is_protected_path(&nm_env));

    let proj_item = CleanItem {
        id: "test:proj".to_string(),
        cleaner_id: "test".to_string(),
        label: "Workspace".to_string(),
        path: proj.clone(),
        allowed_root: None,
        size_bytes: 12,
        file_count: 1,
        category: CleanerCategory::DevProject,
        risk: RiskLevel::Caution,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    assert!(
        guard
            .execute_clean(
                &[proj_item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .is_err(),
        "workspace containing .env must stay blocked"
    );

    // Cleaning .ssh credential hidden inside node_modules MUST stay strictly blocked.
    let evil_nm = home.join("evil_proj/node_modules");
    let ssh_inside_nm = evil_nm.join("bad_pkg/.ssh/id_rsa");
    std::fs::create_dir_all(ssh_inside_nm.parent().expect("ssh parent")).expect("mkdir ssh");
    std::fs::write(&ssh_inside_nm, b"SECRET_KEY").expect("write key");
    let evil_item = CleanItem {
        id: "test:evil_nm".to_string(),
        cleaner_id: "js.node_modules".to_string(),
        label: "Evil node_modules".to_string(),
        path: evil_nm,
        allowed_root: None,
        size_bytes: 10,
        file_count: 1,
        category: CleanerCategory::DevProject,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    assert!(
        guard
            .execute_clean(
                &[evil_item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &CancellationToken::new(),
            )
            .is_err(),
        ".ssh inside node_modules must stay protected"
    );

    // Cleaning the dependency cache roots themselves succeeds despite nested .env test fixtures & 0o555 dirs.
    let cache_items: Vec<CleanItem> = [
        ("node_modules", node_modules.clone()),
        ("bun", bun_cache.clone()),
        ("go", go_mod.clone()),
        ("cargo", cargo_reg.clone()),
    ]
    .into_iter()
    .map(|(tag, path)| CleanItem {
        id: format!("pkg.{tag}"),
        cleaner_id: format!("dev.{tag}"),
        label: tag.to_string(),
        path,
        allowed_root: None,
        size_bytes: 16,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    })
    .collect();

    let sum = guard
        .execute_clean(
            &cache_items,
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("dependency caches with nested .env fixtures must clean cleanly");
    assert_eq!(sum.succeeded_count, 4);
    assert!(!node_modules.exists());
    assert!(!bun_cache.exists());
    assert!(!go_mod.exists());
    assert!(!cargo_reg.exists());
    assert!(proj_env.exists(), "workspace .env must remain untouched");
}

#[cfg(feature = "mutating-engine")]
#[test]
fn trash_directory_not_empty_classification_matches_errno_39() {
    let err = trash::Error::Unknown {
        description: "Directory not empty (os error 39)".to_string(),
    };
    assert!(is_directory_not_empty_trash_err(&err));
    let other = trash::Error::Unknown {
        description: "Permission denied".to_string(),
    };
    assert!(!is_directory_not_empty_trash_err(&other));
}

#[test]
fn trusted_system_exe_resolves_custom_system_root_and_rejects_escape() {
    let custom_env = |name: &str| match name {
        "SystemRoot" => Some(std::ffi::OsString::from(r"D:\WinCustom")),
        _ => None,
    };
    assert!(super::script_ledger::is_bare_or_trusted_system_exe_with(
        r"D:\WinCustom\System32\schtasks.exe",
        custom_env,
    ));
    assert!(super::script_ledger::is_bare_or_trusted_system_exe_with(
        r"D:\WinCustom\SysWOW64\cmd.exe",
        custom_env,
    ));
    assert!(!super::script_ledger::is_bare_or_trusted_system_exe_with(
        r"C:\Windows\System32\schtasks.exe",
        custom_env,
    ));
    assert!(!super::script_ledger::is_bare_or_trusted_system_exe_with(
        r"D:\WinCustom\System32\sub\evil.exe",
        custom_env,
    ));
}

#[cfg(unix)]
#[test]
fn append_operations_log_creates_private_0600_file() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("state/operations.log");
    let rec = AuditRecord {
        id: None,
        session_id: "sess-ops-perm".to_string(),
        timestamp: Utc::now(),
        cleaner_id: "test.cleaner".to_string(),
        path: "/tmp/example".to_string(),
        size_bytes: 42,
        deletion_mode: "Trash".to_string(),
        risk_level: "Safe".to_string(),
        outcome: "Succeeded".to_string(),
        error_msg: None,
    };
    super::script_ledger::append_operations_log(&log_path, &[rec]);
    let mode = std::fs::symlink_metadata(&log_path)
        .expect("stat operations.log")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(unix)]
#[test]
fn append_operations_log_rotates_at_size_limit_and_keeps_0600() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("state/operations.log");
    let mk_rec = |sid: &str| AuditRecord {
        id: None,
        session_id: sid.to_string(),
        timestamp: Utc::now(),
        cleaner_id: "test.cleaner".to_string(),
        path: "/tmp/example-rotated".to_string(),
        size_bytes: 128,
        deletion_mode: "Trash".to_string(),
        risk_level: "Safe".to_string(),
        outcome: "Succeeded".to_string(),
        error_msg: None,
    };

    super::script_ledger::append_operations_log_with_max_bytes(
        &log_path,
        &[mk_rec("sess-first")],
        50,
    );
    assert!(log_path.is_file());
    let rotated = tmp.path().join("state/operations.log.1");
    assert!(!rotated.exists());

    super::script_ledger::append_operations_log_with_max_bytes(
        &log_path,
        &[mk_rec("sess-second")],
        50,
    );
    assert!(rotated.is_file());
    let old_content = std::fs::read_to_string(&rotated).expect("read .1");
    let new_content = std::fs::read_to_string(&log_path).expect("read current");
    assert!(old_content.contains("sess-first"));
    assert!(new_content.contains("sess-second"));
    assert!(!new_content.contains("sess-first"));

    let rot_mode = std::fs::symlink_metadata(&rotated)
        .expect("stat .1")
        .permissions()
        .mode()
        & 0o777;
    let cur_mode = std::fs::symlink_metadata(&log_path)
        .expect("stat log")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(rot_mode, 0o600);
    assert_eq!(cur_mode, 0o600);

    // Refuse symlink at rotated path.
    std::fs::remove_file(&rotated).expect("remove .1");
    let victim = tmp.path().join("victim.txt");
    std::fs::write(&victim, b"keep").expect("write victim");
    std::os::unix::fs::symlink(&victim, &rotated).expect("symlink .1");
    super::script_ledger::append_operations_log_with_max_bytes(
        &log_path,
        &[mk_rec("sess-blocked")],
        50,
    );
    assert_eq!(std::fs::read_to_string(&victim).expect("victim"), "keep");
}

#[cfg(unix)]
#[test]
fn write_clean_report_ledger_is_atomic_0600_and_refuses_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let report_path = tmp.path().join("reports/clean.ledger");
    let summary = CleanSummary {
        session_id: "sess-ledger".to_string(),
        mode: DeletionMode::DryRun,
        freed_bytes: 2048,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![],
    };
    super::script_ledger::write_clean_report_ledger(&report_path, &summary, &[])
        .expect("write ledger");
    let mode = std::fs::symlink_metadata(&report_path)
        .expect("stat ledger")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let victim = tmp.path().join("victim.txt");
    std::fs::write(&victim, b"untouched").expect("write victim");
    let link_path = tmp.path().join("reports/link.ledger");
    std::os::unix::fs::symlink(&victim, &link_path).expect("symlink ledger");
    let err = super::script_ledger::write_clean_report_ledger(&link_path, &summary, &[])
        .expect_err("must refuse symlink");
    assert!(matches!(
        err,
        BroomieError::SafetyViolation(SafetyError::SymlinkEscape { .. })
    ));
    assert_eq!(
        std::fs::read_to_string(&victim).expect("victim untouched"),
        "untouched"
    );
}

#[test]
fn antigravity_cli_conversation_pruner_allowlist_is_strict() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let item = CleanItem {
        id: "agent.storage:agy".to_string(),
        cleaner_id: "ai.agent_storage".to_string(),
        label: "Antigravity CLI Conversations (Agent Storage)".to_string(),
        path: paths.home.join(".gemini/antigravity-cli/conversations"),
        allowed_root: Some(paths.home.join(".gemini/antigravity-cli")),
        size_bytes: 1024,
        file_count: 1,
        category: CleanerCategory::AiAgent,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "agy".to_string(),
            args: vec!["conversations".to_string(), "clean".to_string()],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let ok = |args: &[&str]| {
        super::script_ledger::validate_cli_command(
            &guard,
            &item,
            "agy",
            &args.iter().map(|a| (*a).to_string()).collect::<Vec<_>>(),
        )
    };

    assert!(
        ok(&[
            "conversations",
            "clean",
            "--older-than",
            "7d",
            "--keep-recent",
            "10",
            "--yes"
        ])
        .is_ok()
    );
    assert!(ok(&["conversations", "clean", "--min-size", "1.5GB", "-y"]).is_ok());
    assert!(ok(&["conversations", "compact", "--yes"]).is_ok());
    assert!(ok(&["conversations", "compact", "--delete-backups", "--yes"]).is_ok());

    // Shell metacharacters, arbitrary ids, missing flag values and unbounded digits are rejected.
    for bad in [
        vec!["conversations", "clean", ";rm -rf ~"],
        vec!["conversations", "clean", "--older-than"],
        vec!["conversations", "clean", "--older-than", "7days"],
        vec!["conversations", "clean", "--keep-recent", "-1"],
        vec!["conversations", "clean", "--min-size", "1GB && echo"],
        vec!["clean"],
        vec!["conversations", "list"],
        vec!["conversations", "compact"],
        vec!["conversations", "compact", "--undo"],
        vec!["conversations", "compact", "arbitrary-id", "--yes"],
        vec!["../../bin/sh", "clean", "--yes"],
    ] {
        assert!(
            ok(&bad).is_err(),
            "unsafe agy args must be rejected: {bad:?}"
        );
    }

    // `agy` is only allowed for the agent storage cleaner.
    let mut other = item.clone();
    other.cleaner_id = "dev.docker".to_string();
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &other,
            "agy",
            &["conversations".into(), "clean".into(), "--yes".into()],
        )
        .is_err()
    );
}

#[test]
fn m4_cli_allowlist_validates_crictl_k3s_incus_xcrun_and_rejects_rm() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let item_k8s = CleanItem {
        id: "system.k8s_homelab:cri".to_string(),
        cleaner_id: "system.k8s_homelab".to_string(),
        label: "CRI prune".to_string(),
        path: PathBuf::from("/var/cache/incus"),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Caution,
        method: CleanMethod::CliCommand {
            program: "crictl".to_string(),
            args: vec!["rmi".to_string(), "--prune".to_string()],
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
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "crictl",
            &["rmi".into(), "--prune".into()],
        )
        .is_ok()
    );
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "crictl",
            &["image".into(), "prune".into(), "-f".into()],
        )
        .is_ok()
    );
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "k3s",
            &["crictl".into(), "rmi".into(), "--prune".into()],
        )
        .is_ok()
    );
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "incus",
            &["image".into(), "delete".into(), "ubuntu-2404".into()],
        )
        .is_ok()
    );
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "xcrun",
            &[
                "simctl".into(),
                "runtime".into(),
                "delete".into(),
                "11111111-2222-3333-4444-555555555555".into(),
            ],
        )
        .is_ok()
    );
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "find",
            &[
                "/var/cache/incus".into(),
                "-mindepth".into(),
                "1".into(),
                "-delete".into(),
            ],
        )
        .is_ok()
    );

    // Reject arbitrary rm, unsafe subcommands, and shell injection
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "rm",
            &["-rf".into(), "/var/cache/incus".into()],
        )
        .is_err()
    );
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "crictl",
            &["exec".into(), "id".into()],
        )
        .is_err()
    );
    assert!(
        super::script_ledger::validate_cli_command(&guard, &item_k8s, "k3s", &["server".into()],)
            .is_err()
    );
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "incus",
            &["exec".into(), "c1".into(), "--".into(), "sh".into()],
        )
        .is_err()
    );
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &item_k8s,
            "xcrun",
            &["simctl".into(), "erase".into(), "all".into()],
        )
        .is_err()
    );
}

#[cfg(feature = "mutating-engine")]
#[test]
fn trash_permission_denied_unknown_error_is_classified_with_guidance() {
    let err = trash::Error::Unknown {
        description: "While deleting '\"/Users/alice/Library/Caches/TeamViewer Host\"', trashItemAtURL failed: “TeamViewer Host” couldn’t be moved to the trash because you don’t have permission to access it.".to_string(),
    };
    assert!(
        super::executor::is_permission_denied_trash_err(&err),
        "macOS trashItemAtURL Unknown permission failure must classify as permission denied"
    );
    let formatted = super::executor::format_trash_permission_error(&err);
    assert!(
        formatted.contains("administrator privileges") || formatted.contains("Full Disk Access"),
        "expected actionable permission guidance, got: {formatted}"
    );
}

fn make_file_clean_item(id: &str, path: PathBuf, allowed_root: PathBuf, size: u64) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: "test.parallel".to_string(),
        label: id.to_string(),
        path,
        allowed_root: Some(allowed_root),
        size_bytes: size,
        file_count: 1,
        category: CleanerCategory::DevProject,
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
fn parallel_unlink_cleans_large_node_modules_and_target_trees_and_reports_progress() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let proj_a = home.join("projects/app_a");
    let node_modules = proj_a.join("node_modules");
    let proj_b = home.join("projects/app_b");
    let rust_target = proj_b.join("target");
    std::fs::create_dir_all(&node_modules).expect("mkdir node_modules");
    std::fs::create_dir_all(&rust_target).expect("mkdir target");

    let mut total_files = 0u64;
    for dir_idx in 0..12usize {
        let pkg_dir = node_modules.join(format!("pkg-{dir_idx}/dist/sub"));
        std::fs::create_dir_all(&pkg_dir).expect("mkdir pkg");
        for f_idx in 0..10usize {
            let p = pkg_dir.join(format!("file-{f_idx}.js"));
            std::fs::write(&p, b"export const x = 1;\n").expect("write js");
            if f_idx == 0 {
                let mut perms = std::fs::metadata(&p).expect("meta").permissions();
                perms.set_readonly(true);
                std::fs::set_permissions(&p, perms).expect("set readonly");
            }
            total_files += 1;
        }
    }
    for dir_idx in 0..8usize {
        let obj_dir = rust_target.join(format!("debug/deps/crate_{dir_idx}"));
        std::fs::create_dir_all(&obj_dir).expect("mkdir deps");
        for f_idx in 0..12usize {
            std::fs::write(obj_dir.join(format!("obj_{f_idx}.rlib")), vec![7u8; 64])
                .expect("write rlib");
            total_files += 1;
        }
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("file-1.js", node_modules.join("pkg-0/dist/sub/link.js"))
            .expect("safe relative symlink inside node_modules");
    }
    assert!(total_files > 200);

    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();
    let seen_progress = std::sync::Mutex::new(Vec::<(usize, usize, u64)>::new());

    let items = vec![
        make_file_clean_item("nm", node_modules.clone(), proj_a, 10_000),
        make_file_clean_item("tgt", rust_target.clone(), proj_b, 20_000),
    ];
    let summary = guard
        .execute_clean_with_progress_and_staging(
            &items,
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &cancel,
            Some(&|done, total, freed| {
                seen_progress
                    .lock()
                    .expect("lock progress")
                    .push((done, total, freed));
            }),
            None,
            StagingPolicy::SyncOnly,
        )
        .expect("parallel permanent clean");

    assert_eq!(summary.succeeded_count, 2);
    assert_eq!(summary.failed_count, 0);
    assert_eq!(summary.freed_bytes, 30_000);
    assert!(!node_modules.exists());
    assert!(!rust_target.exists());
    let progress = seen_progress.into_inner().expect("progress vec");
    assert_eq!(progress.len(), 2);
    assert_eq!(progress[0].0, 1);
    assert_eq!(progress[1], (2, 2, 30_000));
    let log = std::fs::read_to_string(paths.state_dir.join("operations.log")).expect("ops log");
    assert!(log.contains("node_modules"));
    assert!(log.contains("target"));
}

#[cfg(unix)]
#[test]
fn parallel_unlink_blocks_protected_symlink_and_git_under_concurrency() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let ssh_dir = home.join(".ssh");
    let ssh_key = ssh_dir.join("id_ed25519");
    std::fs::create_dir_all(&ssh_dir).expect("mkdir .ssh");
    std::fs::write(&ssh_key, b"PRIVATE-KEY").expect("write ssh key");

    let safe_cache = home.join(".cache/safe_parallel_sibling");
    std::fs::create_dir_all(safe_cache.join("a")).expect("mkdir safe_a");
    std::fs::create_dir_all(safe_cache.join("b")).expect("mkdir safe_b");
    std::fs::write(safe_cache.join("a/ok.bin"), b"ok").expect("write safe");

    let unsafe_dir = home.join(".cache/unsafe_symlink_trap");
    std::fs::create_dir_all(unsafe_dir.join("sub1")).expect("mkdir sub1");
    std::fs::create_dir_all(unsafe_dir.join("sub2")).expect("mkdir sub2");
    std::fs::write(unsafe_dir.join("sub1/victim.bin"), b"stay").expect("write victim");
    std::os::unix::fs::symlink(&ssh_key, unsafe_dir.join("sub2/escape"))
        .expect("symlink to protected .ssh");

    let git_trap = home.join("projects/git_marker_trap");
    std::fs::create_dir_all(git_trap.join("nested/.git")).expect("mkdir .git");
    std::fs::write(git_trap.join("nested/.git/HEAD"), b"ref: refs/heads/main\n")
        .expect("write HEAD");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    let items = vec![
        make_file_clean_item("safe", safe_cache.clone(), home.join(".cache"), 64),
        make_file_clean_item("unsafe_sym", unsafe_dir.clone(), home.join(".cache"), 64),
        make_file_clean_item("unsafe_git", git_trap.clone(), home.join("projects"), 64),
    ];
    let summary = guard
        .execute_clean_with_progress_and_staging(
            &items,
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &cancel,
            None,
            None,
            StagingPolicy::SyncOnly,
        )
        .expect("mixed batch summarizes safe success + failed traps");

    assert_eq!(summary.succeeded_count, 1);
    assert_eq!(summary.failed_count, 2);
    assert!(!safe_cache.exists());
    assert!(unsafe_dir.join("sub1/victim.bin").exists());
    assert!(git_trap.join("nested/.git/HEAD").exists());
    assert!(ssh_key.exists());
}

#[test]
fn atomic_staging_async_drain_exdev_fallback_and_orphan_sweep() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let target_async = home.join("projects/fast_app/node_modules");
    std::fs::create_dir_all(target_async.join("pkg/sub")).expect("mkdir async");
    for i in 0..32usize {
        std::fs::write(target_async.join(format!("pkg/sub/f{i}.js")), vec![1u8; 32])
            .expect("write js");
    }

    let paths = StandardPaths::for_home(home.clone());
    std::fs::create_dir_all(&paths.state_dir).expect("mkdir state_dir");
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    // 1. Same-FS atomic rename-to-staging returns immediately with target gone, and background
    //    drain finishes cleanly on flush.
    let item_async = make_file_clean_item(
        "async",
        target_async.clone(),
        home.join("projects/fast_app"),
        1024,
    );
    let summary_async = guard
        .execute_clean_with_progress_and_staging(
            &[item_async],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &cancel,
            None,
            None,
            StagingPolicy::AsyncIfEligible {
                item_bytes_hint: 1024,
            },
        )
        .expect("async staged clean");
    assert_eq!(summary_async.succeeded_count, 1);
    assert!(
        !target_async.exists(),
        "original directory must disappear immediately after atomic rename-to-staging"
    );
    flush_pending_staging_drains();
    let leftover_staging: Vec<_> = std::fs::read_dir(&paths.state_dir)
        .expect("read state_dir")
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(STAGING_DIR_PREFIX)
        })
        .collect();
    assert!(
        leftover_staging.is_empty(),
        "staging directories must be empty/removed after background drain flush: {leftover_staging:?}"
    );

    // 2. EXDEV / fallback simulation seamlessly drains synchronously via direct parallel unlink.
    let target_exdev = home.join("projects/exdev_app/node_modules");
    std::fs::create_dir_all(target_exdev.join("sub")).expect("mkdir exdev");
    std::fs::write(target_exdev.join("sub/mod.js"), b"fallback").expect("write exdev");
    let guard_exdev = guard.clone().with_test_force_staging_exdev(true);
    let item_exdev = make_file_clean_item(
        "exdev",
        target_exdev.clone(),
        home.join("projects/exdev_app"),
        64,
    );
    let summary_exdev = guard_exdev
        .execute_clean_with_progress_and_staging(
            &[item_exdev],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &cancel,
            None,
            None,
            StagingPolicy::AsyncIfEligible {
                item_bytes_hint: 64,
            },
        )
        .expect("exdev fallback clean");
    assert_eq!(summary_exdev.succeeded_count, 1);
    assert!(!target_exdev.exists());

    // 3. Startup orphan sweep removes dead-PID staging dirs via SafetyGuard while skipping live PIDs
    //    and blocking protected `.git` markers; read-only backend startup never sweeps.
    let dead_staging = paths
        .state_dir
        .join(format!("{STAGING_DIR_PREFIX}99999999/0/stale"));
    std::fs::create_dir_all(&dead_staging).expect("mkdir dead staging");
    std::fs::write(dead_staging.join("old.bin"), b"stale").expect("write stale");

    let live_staging = paths
        .state_dir
        .join(format!("{STAGING_DIR_PREFIX}{}/0/live", std::process::id()));
    std::fs::create_dir_all(&live_staging).expect("mkdir live staging");
    std::fs::write(live_staging.join("keep.bin"), b"live").expect("write live");

    let git_trap_staging = paths
        .state_dir
        .join(format!("{STAGING_DIR_PREFIX}99999998/0/trap"));
    std::fs::create_dir_all(git_trap_staging.join(".git")).expect("mkdir git trap");
    std::fs::write(
        git_trap_staging.join(".git/HEAD"),
        b"ref: refs/heads/main\n",
    )
    .expect("write HEAD");

    let ro_backend =
        crate::RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro backend");
    drop(ro_backend);
    assert!(
        dead_staging.exists(),
        "read-only MCP startup must never sweep or modify staging directories"
    );

    let swept = guard.sweep_orphan_staging_dirs();
    assert!(swept >= 1, "expected dead-PID staging dir to be swept");
    assert!(
        !dead_staging.exists(),
        "dead-PID staging entry must be removed"
    );
    assert!(
        live_staging.join("keep.bin").exists(),
        "live-PID staging must be preserved"
    );
    assert!(
        git_trap_staging.join(".git/HEAD").exists(),
        "SafetyGuard must refuse deleting staging dir containing .git marker"
    );
}

#[test]
fn builtin_weekly_dev_hygiene_profile_defaults_to_permanent_delete() {
    let profiles = crate::config::default_hygiene_profiles();
    let weekly_dev = profiles
        .iter()
        .find(|p| p.name == "weekly-dev")
        .expect("weekly-dev builtin profile");
    assert!(weekly_dev.categories.contains(&CleanerCategory::DevGlobal));
    assert!(weekly_dev.categories.contains(&CleanerCategory::DevProject));
    assert!(weekly_dev.categories.contains(&CleanerCategory::AiAgent));
    assert!(weekly_dev.permanent_delete);
}

#[test]
fn container_cli_allowlist_permits_network_prune_and_strict_docker_context() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

    let docker_item = CleanItem {
        id: "dev.docker:ctx:orbstack:docker_network_prune".to_string(),
        cleaner_id: "dev.docker".to_string(),
        label: "[OrbStack] Unused networks".to_string(),
        path: PathBuf::from("/var/lib/docker"),
        allowed_root: None,
        size_bytes: 0,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "docker".to_string(),
            args: vec![
                "--context".into(),
                "orbstack".into(),
                "network".into(),
                "prune".into(),
                "-f".into(),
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

    // Network prune allowed across docker, podman, nerdctl.
    for prog in ["docker", "podman", "nerdctl"] {
        assert!(
            super::script_ledger::validate_cli_command(
                &guard,
                &docker_item,
                prog,
                &["network".into(), "prune".into(), "-f".into()],
            )
            .is_ok(),
            "{prog} network prune -f should be allowed"
        );
        assert!(
            super::script_ledger::validate_cli_command(
                &guard,
                &docker_item,
                prog,
                &["network".into(), "prune".into(), "-a".into(), "-f".into()],
            )
            .is_ok(),
            "{prog} network prune -a -f should be allowed"
        );
    }

    // Valid Docker contexts allowed for prune and buildx rm -f.
    for ctx in [
        "desktop-linux",
        "orbstack",
        "kiri",
        "colima",
        "rancher-desktop",
        "prod.v2_ctx",
    ] {
        for sub in [
            "system",
            "builder",
            "image",
            "container",
            "volume",
            "network",
        ] {
            assert!(
                super::script_ledger::validate_cli_command(
                    &guard,
                    &docker_item,
                    "docker",
                    &[
                        "--context".into(),
                        ctx.into(),
                        sub.into(),
                        "prune".into(),
                        "-f".into(),
                    ],
                )
                .is_ok(),
                "docker --context {ctx} {sub} prune -f should be allowed"
            );
        }
        assert!(
            super::script_ledger::validate_cli_command(
                &guard,
                &docker_item,
                "docker",
                &[
                    "--context".into(),
                    ctx.into(),
                    "buildx".into(),
                    "rm".into(),
                    "-f".into(),
                    "stale-builder".into(),
                ],
            )
            .is_ok(),
            "docker --context {ctx} buildx rm -f should be allowed"
        );
    }

    // Reject invalid / flag-like / traversal / injection context names and non-docker --context.
    let long_ctx = "a".repeat(129);
    for bad_ctx in [
        "",
        "-foo",
        ".hidden",
        "_leading",
        "foo..bar",
        "foo/bar",
        "foo\\bar",
        "foo bar",
        "foo;rm",
        "foo$(id)",
        "foo`id`",
        "foo\nbar",
        long_ctx.as_str(),
    ] {
        assert!(
            !super::script_ledger::is_valid_docker_context_name(bad_ctx),
            "context '{bad_ctx}' must be rejected"
        );
        assert!(
            super::script_ledger::validate_cli_command(
                &guard,
                &docker_item,
                "docker",
                &[
                    "--context".into(),
                    bad_ctx.into(),
                    "system".into(),
                    "prune".into(),
                    "-f".into(),
                ],
            )
            .is_err(),
            "docker --context '{bad_ctx}' must be rejected"
        );
        assert!(
            super::script_ledger::validate_cli_command(
                &guard,
                &docker_item,
                "docker",
                &[
                    "--context".into(),
                    bad_ctx.into(),
                    "buildx".into(),
                    "rm".into(),
                    "-f".into(),
                    "builder1".into(),
                ],
            )
            .is_err(),
            "docker --context '{bad_ctx}' buildx rm must be rejected"
        );
    }

    // Reject duplicate --context flags, misplaced --context, and --context on podman/nerdctl.
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &docker_item,
            "docker",
            &[
                "--context".into(),
                "orbstack".into(),
                "--context".into(),
                "kiri".into(),
                "system".into(),
                "prune".into(),
                "-f".into(),
            ],
        )
        .is_err()
    );
    assert!(
        super::script_ledger::validate_cli_command(
            &guard,
            &docker_item,
            "docker",
            &[
                "system".into(),
                "prune".into(),
                "--context".into(),
                "orbstack".into(),
                "-f".into(),
            ],
        )
        .is_err()
    );
    for prog in ["podman", "nerdctl", "finch"] {
        assert!(
            super::script_ledger::validate_cli_command(
                &guard,
                &docker_item,
                prog,
                &[
                    "--context".into(),
                    "orbstack".into(),
                    "network".into(),
                    "prune".into(),
                    "-f".into(),
                ],
            )
            .is_err(),
            "{prog} --context must be rejected"
        );
    }
}

#[test]
fn non_docker_oci_cli_allowlist_apple_container_nerdctl_and_finch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let oci_item = CleanItem {
        id: "dev.docker:apple_container_prune".to_string(),
        cleaner_id: "dev.docker".to_string(),
        label: "OCI Runtime Prune".to_string(),
        path: PathBuf::from("/var/lib/containerd"),
        allowed_root: None,
        size_bytes: 0,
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

    // Apple `container` strictly allowlisted prune forms.
    for ok_args in [
        vec!["prune"],
        vec!["image", "prune"],
        vec!["image", "prune", "--all"],
        vec!["image", "prune", "-a"],
        vec!["volume", "prune"],
    ] {
        let args: Vec<String> = ok_args.into_iter().map(str::to_string).collect();
        assert!(
            super::script_ledger::validate_cli_command(&guard, &oci_item, "container", &args)
                .is_ok(),
            "container {args:?} should be allowed"
        );
    }

    for bad_args in [
        vec!["system", "prune", "-f"],
        vec!["volume", "prune", "--all"],
        vec!["volume", "prune", "-f"],
        vec!["prune", "--all"],
        vec!["run", "alpine"],
        vec!["exec", "c1", "sh"],
        vec!["image", "prune", "--all", "--extra"],
        vec!["--context", "orbstack", "prune"],
    ] {
        let args: Vec<String> = bad_args.into_iter().map(str::to_string).collect();
        assert!(
            super::script_ledger::validate_cli_command(&guard, &oci_item, "container", &args)
                .is_err(),
            "container {args:?} must be rejected"
        );
    }

    // nerdctl & finch prune forms (including --all / --force variants).
    for prog in ["nerdctl", "finch"] {
        for sub in [
            "system",
            "builder",
            "image",
            "container",
            "volume",
            "network",
        ] {
            for flags in [
                vec!["-f"],
                vec!["--force"],
                vec!["-a", "-f"],
                vec!["--all", "--force"],
            ] {
                let mut args = vec![sub.to_string(), "prune".to_string()];
                args.extend(flags.into_iter().map(str::to_string));
                assert!(
                    super::script_ledger::validate_cli_command(&guard, &oci_item, prog, &args)
                        .is_ok(),
                    "{prog} {args:?} should be allowed"
                );
            }
        }
        for bad_args in [
            vec!["system", "prune"],
            vec!["system", "prune", "--volumes", "-f"],
            vec!["run", "--rm", "alpine"],
            vec!["buildx", "rm", "-f", "builder1"],
            vec!["volume", "rm", "vol1"],
        ] {
            let args: Vec<String> = bad_args.into_iter().map(str::to_string).collect();
            assert!(
                super::script_ledger::validate_cli_command(&guard, &oci_item, prog, &args).is_err(),
                "{prog} {args:?} must be rejected"
            );
        }
    }
}

#[test]
fn core1_inspect_basket_bounds_open_fds_on_wide_tree_and_fails_closed_on_unreadable_subdir() {
    use broomie_analyzer::{BasketItem, FileVisualCategory};

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let wide_root = home.join("wide_staging");
    std::fs::create_dir_all(&wide_root).expect("mkdir wide_root");

    // Create 320 sibling subdirectories (exceeding macOS default RLIMIT_NOFILE=256) with a
    // nested protected `.ssh` marker inside one of the deepest/last siblings.
    for i in 0..320 {
        let sub = wide_root.join(format!("pkg-{i:04}"));
        std::fs::create_dir(&sub).expect("mkdir sibling");
        if i == 319 {
            std::fs::create_dir(sub.join(".ssh")).expect("mkdir .ssh");
        }
    }

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let reports = guard
        .inspect_basket_item_risks(
            &[BasketItem {
                path: wide_root.clone(),
                size_bytes: 0,
                is_dir: true,
                category: FileVisualCategory::Other,
            }],
            &CancellationToken::new(),
        )
        .expect("inspect wide basket dir");
    assert_eq!(reports.len(), 1);
    assert!(
        reports[0].hard_blocked_reason.is_some(),
        "protected .ssh marker inside 320-wide sibling tree must be detected and hard-blocked"
    );

    // On Unix (non-root), an unreadable subdirectory must fail-closed rather than be silently skipped.
    #[cfg(unix)]
    if nix::unistd::geteuid().as_raw() != 0 {
        use std::os::unix::fs::PermissionsExt;

        let blocked_root = home.join("unreadable_staging");
        let secret_sub = blocked_root.join("locked_subdir");
        std::fs::create_dir_all(&secret_sub).expect("mkdir locked_subdir");
        std::fs::set_permissions(&secret_sub, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");

        let blocked_reports = guard
            .inspect_basket_item_risks(
                &[BasketItem {
                    path: blocked_root.clone(),
                    size_bytes: 0,
                    is_dir: true,
                    category: FileVisualCategory::Other,
                }],
                &CancellationToken::new(),
            )
            .expect("inspect unreadable basket dir");

        // Restore permissions before assertions so TempDir cleanup always succeeds.
        std::fs::set_permissions(&secret_sub, std::fs::Permissions::from_mode(0o700))
            .expect("restore chmod 700");

        assert_eq!(blocked_reports.len(), 1);
        assert!(
            blocked_reports[0].hard_blocked_reason.is_some(),
            "unreadable subdirectory inside staged folder must fail-closed with hard_blocked_reason"
        );
    }
}

#[test]
fn guards_basket_dir_fallback_io_err_skips_not_found_and_fails_closed_otherwise() {
    let dir = Path::new(r"C:\Users\alice\staged\dir");
    let mut report = BasketItemRiskReport {
        path: dir.to_path_buf(),
        hard_blocked_reason: None,
        nested_git_samples: Vec::new(),
        nested_git_count: 0,
        nested_env_samples: Vec::new(),
        nested_env_count: 0,
        scan_truncated: false,
        is_cloud_placeholder: false,
        cloud_provider: None,
    };

    assert!(
        handle_basket_dir_io_err(
            dir,
            std::io::Error::new(std::io::ErrorKind::NotFound, "vanished"),
            &mut report,
        ),
        "NotFound on ReadDir item should be skipped"
    );
    assert!(report.hard_blocked_reason.is_none());

    assert!(
        !handle_basket_dir_io_err(
            dir,
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied"),
            &mut report,
        ),
        "non-NotFound ReadDir item error must fail closed"
    );
    let reason = report
        .hard_blocked_reason
        .as_deref()
        .expect("hard_blocked_reason populated");
    assert!(
        reason.contains("access denied") && reason.contains(r"C:\Users\alice\staged\dir"),
        "unexpected hard_blocked_reason: {reason}"
    );
}

#[cfg(unix)]
static TEST_PATH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(unix)]
struct TestPathPrependGuard {
    prev_path: Option<std::ffi::OsString>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(unix)]
impl TestPathPrependGuard {
    fn prepend(dir: &Path) -> Self {
        let lock = TEST_PATH_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev_path = std::env::var_os("PATH");
        let mut combined = std::ffi::OsString::from(dir.as_os_str());
        if let Some(ref existing) = prev_path
            && !existing.is_empty()
        {
            combined.push(":");
            combined.push(existing);
        }
        // SAFETY: Serialized across unit tests via `TEST_PATH_LOCK` and restored by `Drop`.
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
impl Drop for TestPathPrependGuard {
    fn drop(&mut self) {
        // SAFETY: Serialized via `TEST_PATH_LOCK`; restores original process `PATH`.
        unsafe {
            match self.prev_path.take() {
                Some(prev) => std::env::set_var("PATH", prev),
                None => std::env::remove_var("PATH"),
            }
        }
    }
}

fn write_test_executable(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir executable parent");
    }
    std::fs::write(path, body).expect("write executable");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 executable");
    }
}

#[test]
fn mise_installed_binary_resolution_prefers_latest_highest_version_aliases_and_windows_suffixes() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let unix_mise_data = home.join(".local/share/mise");
    let win_mise_data = home.join("AppData/Local/mise");
    let mise_data = tmp.path().join("custom_mise_data");
    let xdg_data = tmp.path().join("xdg_data");

    // 1. Default POSIX data dir installs/go/<ver>/bin/go: picks highest version when `latest` is absent.
    for ver in ["1.9.0", "1.27.4", "1.27.5-rc1", "1.27.5", "1.27.10"] {
        write_test_executable(
            &unix_mise_data.join("installs/go").join(ver).join("bin/go"),
            "#!/bin/sh\nexit 0\n",
        );
    }
    let no_latest = resolve_mise_installed_binary_with("go", &home, false, false, false, |_| None)
        .expect("must resolve highest go version");
    assert_eq!(
        no_latest,
        std::fs::canonicalize(unix_mise_data.join("installs/go/1.27.10/bin/go"))
            .expect("canon 1.27.10")
    );

    // 2. When `latest` exists (including as an internal symlink), prefer `latest`.
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        unix_mise_data.join("installs/go/1.27.5"),
        unix_mise_data.join("installs/go/latest"),
    )
    .expect("symlink latest -> 1.27.5");
    #[cfg(not(unix))]
    write_test_executable(
        &unix_mise_data.join("installs/go/latest/bin/go"),
        "#!/bin/sh\nexit 0\n",
    );
    let with_latest =
        resolve_mise_installed_binary_with("go", &home, false, false, false, |_| None)
            .expect("must resolve latest go");
    let expected_latest = if cfg!(unix) {
        std::fs::canonicalize(unix_mise_data.join("installs/go/1.27.5/bin/go"))
            .expect("canon 1.27.5")
    } else {
        std::fs::canonicalize(unix_mise_data.join("installs/go/latest/bin/go"))
            .expect("canon latest")
    };
    assert_eq!(with_latest, expected_latest);

    // 3. Binary placed at version root `installs/<tool>/<ver>/<prog>` when `bin/` is absent.
    write_test_executable(
        &unix_mise_data.join("installs/uv/0.6.1/uv"),
        "#!/bin/sh\nexit 0\n",
    );
    let root_bin = resolve_mise_installed_binary_with("uv", &home, false, false, false, |_| None)
        .expect("must resolve root binary");
    assert_eq!(
        root_bin,
        std::fs::canonicalize(unix_mise_data.join("installs/uv/0.6.1/uv")).expect("canon uv")
    );

    // 4. Common tool aliases (`npm`/`npx`/`corepack` -> `node`, `pip`/`pip3` -> `python`, `cargo`/`rustc` -> `rust`).
    // Use host-native `windows_mode = cfg!(windows)` when passing host `TempDir` via `MISE_DATA_DIR`/`XDG_DATA_HOME`.
    let host_exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    write_test_executable(
        &mise_data.join(format!("installs/uv/0.7.0/uv{host_exe_suffix}")),
        "#!/bin/sh\nexit 0\n",
    );
    write_test_executable(
        &xdg_data.join(format!(
            "mise/installs/node/22.14.0/bin/npm{host_exe_suffix}"
        )),
        "#!/bin/sh\nexit 0\n",
    );
    write_test_executable(
        &xdg_data.join(format!(
            "mise/installs/node/22.14.0/bin/npx{host_exe_suffix}"
        )),
        "#!/bin/sh\nexit 0\n",
    );
    write_test_executable(
        &xdg_data.join(format!(
            "mise/installs/node/22.14.0/bin/corepack{host_exe_suffix}"
        )),
        "#!/bin/sh\nexit 0\n",
    );
    write_test_executable(
        &unix_mise_data.join("installs/python/3.13.2/bin/pip3"),
        "#!/bin/sh\nexit 0\n",
    );
    write_test_executable(
        &home.join("Library/Application Support/mise/installs/rust/1.88.0/bin/cargo"),
        "#!/bin/sh\nexit 0\n",
    );
    let env_lookup = |k: &str| match k {
        "MISE_DATA_DIR" => Some(mise_data.as_os_str().to_os_string()),
        "XDG_DATA_HOME" => Some(xdg_data.as_os_str().to_os_string()),
        _ => None,
    };
    let custom_uv =
        resolve_mise_installed_binary_with("uv", &home, false, cfg!(windows), false, env_lookup)
            .expect("expected MISE_DATA_DIR override resolution for uv");
    assert_eq!(
        custom_uv,
        std::fs::canonicalize(mise_data.join(format!("installs/uv/0.7.0/uv{host_exe_suffix}")))
            .expect("canon custom uv")
    );
    for prog in ["npm", "npx", "corepack"] {
        let resolved = resolve_mise_installed_binary_with(
            prog,
            &home,
            false,
            cfg!(windows),
            false,
            env_lookup,
        )
        .unwrap_or_else(|| panic!("expected node alias resolution for {prog}"));
        assert!(resolved.ends_with(format!("node/22.14.0/bin/{prog}{host_exe_suffix}")));
    }
    let pip3 = resolve_mise_installed_binary_with("pip3", &home, false, false, false, |_| None)
        .expect("expected python alias for pip3");
    assert!(pip3.ends_with("python/3.13.2/bin/pip3"));
    let cargo = resolve_mise_installed_binary_with("cargo", &home, false, false, true, |_| None)
        .expect("expected macOS Application Support rust resolution for cargo");
    assert!(cargo.ends_with("rust/1.88.0/bin/cargo"));

    // 5. Windows-style program path and `.exe`/`.cmd` suffix handling under `home/AppData/Local/mise`.
    write_test_executable(
        &win_mise_data.join("installs/go/1.27.5/bin/go.exe"),
        "fake-pe",
    );
    write_test_executable(
        &win_mise_data.join("installs/node/22.14.0/bin/npm.cmd"),
        "@echo off\r\n",
    );
    let win_go = resolve_mise_installed_binary_with(
        r"C:\Users\alice\AppData\Local\mise\shims\go.exe",
        &home,
        false,
        true,
        false,
        |_| None,
    )
    .expect("must resolve Windows go.exe from Windows shim path");
    assert!(win_go.ends_with("go.exe"));

    let win_npm = resolve_mise_installed_binary_with("npm", &home, false, true, false, |_| None)
        .expect("must resolve Windows npm.cmd for bare npm");
    assert!(win_npm.ends_with("npm.cmd"));

    // Windows mode must reject non-runnable files without `.exe`/`.cmd`/`.bat`/`.com`.
    write_test_executable(
        &win_mise_data.join("installs/ruff/0.9.0/bin/ruff"),
        "not-a-windows-exe",
    );
    write_test_executable(
        &win_mise_data.join("installs/ruff/0.9.0/bin/ruff.txt"),
        "not-a-windows-exe",
    );
    assert!(
        resolve_mise_installed_binary_with("ruff", &home, false, true, false, |_| None).is_none(),
        "Windows mode must reject extensionless or non-runnable candidates"
    );

    // Stripping Windows `.exe` suffix on non-Windows paths also resolves Unix `go`.
    let unix_from_exe = resolve_mise_installed_binary_with(
        r"C:\Users\alice\AppData\Local\mise\shims\go.exe",
        &home,
        false,
        false,
        false,
        |_| None,
    )
    .expect("must strip .exe when resolving Unix binary");
    assert_eq!(unix_from_exe, expected_latest);
}

#[cfg(unix)]
#[test]
fn mise_installed_binary_security_rejects_escapes_shims_and_world_writable() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let mise_data = tmp.path().join("mise_data");
    let outside_bin = tmp.path().join("outside_evil_go");
    write_test_executable(&outside_bin, "#!/bin/sh\nexit 0\n");

    let shims_go = mise_data.join("shims/go");
    write_test_executable(&shims_go, "#!/bin/sh\nexit 1\n");

    // 1. Symlink escaping `installs/go` must be rejected.
    let escape_bin = mise_data.join("installs/go/1.27.5/bin/go");
    std::fs::create_dir_all(escape_bin.parent().expect("parent")).expect("mkdir");
    symlink(&outside_bin, &escape_bin).expect("symlink escape");
    assert!(
        resolve_mise_installed_binary_with("go", &home, false, false, false, |k| {
            (k == "MISE_DATA_DIR").then(|| mise_data.as_os_str().to_os_string())
        })
        .is_none(),
        "escaping symlink inside installs/go must be rejected"
    );
    std::fs::remove_file(&escape_bin).expect("remove escape link");

    // 2. Symlink pointing into `shims/` must be rejected.
    symlink(&shims_go, &escape_bin).expect("symlink to shims");
    assert!(
        resolve_mise_installed_binary_with("go", &home, false, false, false, |k| {
            (k == "MISE_DATA_DIR").then(|| mise_data.as_os_str().to_os_string())
        })
        .is_none(),
        "symlink to mise/shims must be rejected"
    );
    std::fs::remove_file(&escape_bin).expect("remove shims link");

    // 3. `latest` symlink escaping `installs/go` must be rejected.
    let outside_dir = tmp.path().join("outside_go_dir");
    write_test_executable(&outside_dir.join("bin/go"), "#!/bin/sh\nexit 0\n");
    symlink(&outside_dir, mise_data.join("installs/go/latest")).expect("symlink latest escape");
    assert!(
        resolve_mise_installed_binary_with("go", &home, false, false, false, |k| {
            (k == "MISE_DATA_DIR").then(|| mise_data.as_os_str().to_os_string())
        })
        .is_none(),
        "escaping `latest` symlink must be rejected"
    );
    std::fs::remove_file(mise_data.join("installs/go/latest")).expect("remove latest escape");

    // 4. World-writable executable (0o777) must be rejected.
    write_test_executable(&escape_bin, "#!/bin/sh\nexit 0\n");
    std::fs::set_permissions(&escape_bin, std::fs::Permissions::from_mode(0o777))
        .expect("chmod 0777");
    assert!(
        resolve_mise_installed_binary_with("go", &home, false, false, false, |k| {
            (k == "MISE_DATA_DIR").then(|| mise_data.as_os_str().to_os_string())
        })
        .is_none(),
        "world-writable binary must be rejected"
    );

    // 5. World-writable parent bin directory (0o777) with 0o755 binary must also be rejected.
    std::fs::set_permissions(&escape_bin, std::fs::Permissions::from_mode(0o755))
        .expect("chmod 0755");
    std::fs::set_permissions(
        escape_bin.parent().expect("bin dir"),
        std::fs::Permissions::from_mode(0o777),
    )
    .expect("chmod bin 0777");
    assert!(
        resolve_mise_installed_binary_with("go", &home, false, false, false, |k| {
            (k == "MISE_DATA_DIR").then(|| mise_data.as_os_str().to_os_string())
        })
        .is_none(),
        "binary under world-writable bin dir must be rejected"
    );
    std::fs::set_permissions(
        escape_bin.parent().expect("bin dir"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("restore bin 0755");

    // 6. Non-executable regular file (0o644) must be rejected.
    std::fs::set_permissions(&escape_bin, std::fs::Permissions::from_mode(0o644))
        .expect("chmod 0644");
    assert!(
        resolve_mise_installed_binary_with("go", &home, false, false, false, |k| {
            (k == "MISE_DATA_DIR").then(|| mise_data.as_os_str().to_os_string())
        })
        .is_none(),
        "non-executable file must be rejected"
    );
}

#[cfg(unix)]
#[test]
fn mise_shim_resolution_and_actionable_fallback_error_end_to_end() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let fake_bin = tmp.path().join("fake_bin");
    let shim_go = fake_bin.join("go");
    write_test_executable(
        &shim_go,
        "#!/bin/sh\n\
         echo '\x1b[31mmise ERROR\x1b[0m No version is set for shim: go. Run `mise use -g go@1.27.5` to set a default, or `mise x go@1.27.5 -- go` to run it once.' >&2\n\
         echo 'mise ERROR Version: 2026.12.4 linux-x64' >&2\n\
         echo 'mise ERROR Run with --verbose or MISE_VERBOSE=1 for more information' >&2\n\
         exit 1\n",
    );

    let mod_root = home.join("go/pkg/mod");
    let aws_fixture = mod_root.join("github.com/aws/aws-sdk-go-v2/testdata/.aws");
    std::fs::create_dir_all(&aws_fixture).expect("mkdir .aws fixture");
    std::fs::write(aws_fixture.join("credentials"), b"[default]\n").expect("write fixture");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    let go_item = CleanItem {
        id: "dev.go:modcache_mise_test".to_string(),
        cleaner_id: "dev.go".to_string(),
        label: "Go Module Cache (GOMODCACHE)".to_string(),
        path: mod_root.clone(),
        allowed_root: Some(home.join("go/pkg")),
        size_bytes: 1024,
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

    let _path_guard = TestPathPrependGuard::prepend(&fake_bin);

    // 1. Without any installed mise `go` binary, fallback hits `.aws` ProtectedPath and MUST
    //    preserve `SafetyError::ProtectedPath` while surfacing BOTH `.aws` and the `mise` shim hint.
    let err_no_install = guard
        .execute_clean(
            std::slice::from_ref(&go_item),
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect_err("fallback hitting .aws must fail with ProtectedPath");
    match &err_no_install {
        BroomieError::SafetyViolation(SafetyError::ProtectedPath { path, reason }) => {
            assert!(
                path.to_string_lossy().contains(".aws")
                    && reason.contains("protected entry encountered inside cleanup target")
                    && !reason.contains("trash target"),
                "expected `.aws` fallback block reason using 'cleanup target', got path={} reason={reason}",
                path.display()
            );
            assert!(
                reason.contains("mise ERROR No version is set for shim: go")
                    && reason.contains("mise use -g go@1.27.5"),
                "expected actionable mise shim hint alongside fallback failure, got: {reason}"
            );
            assert!(
                !reason.contains('\x1b') && !reason.contains("Run with --verbose"),
                "expected ANSI/boilerplate-stripped single-line hint, got: {reason}"
            );
            let rendered = err_no_install.to_string();
            assert!(
                rendered.contains(".aws")
                    && rendered.contains("mise ERROR No version is set for shim: go"),
                "rendered error must surface both .aws and mise shim hint: {rendered}"
            );
        }
        other => panic!("expected SafetyViolation(ProtectedPath), got: {other:?}"),
    }

    // 2. When a real installed `go` binary fails, retry failure + shim hint + `.aws` are surfaced.
    let installed_go = home.join(".local/share/mise/installs/go/1.27.5/bin/go");
    write_test_executable(
        &installed_go,
        "#!/bin/sh\necho 'go: simulated permission error' >&2\nexit 2\n",
    );
    let err_retry_fail = guard
        .execute_clean(
            std::slice::from_ref(&go_item),
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect_err("retry failure + .aws fallback must fail with ProtectedPath");
    match &err_retry_fail {
        BroomieError::SafetyViolation(SafetyError::ProtectedPath { path, reason }) => {
            assert!(
                path.to_string_lossy().contains(".aws")
                    && reason.contains("protected entry encountered")
                    && reason.contains("mise ERROR No version is set for shim: go")
                    && reason.contains("simulated permission error"),
                "expected fallback + shim + retry failure details, got path={} reason={reason}",
                path.display()
            );
        }
        other => panic!("expected SafetyViolation(ProtectedPath), got: {other:?}"),
    }

    // 3. When the installed `go` binary succeeds with the exact validated args, cleanup succeeds!
    let args_marker = tmp.path().join("invoked_args.txt");
    write_test_executable(
        &installed_go,
        &format!(
            "#!/bin/sh\n\
             printf '%s ' \"$@\" > \"{}\"\n\
             rm -rf \"{}\"\n",
            args_marker.display(),
            mod_root.display(),
        ),
    );
    let ok_sum = guard
        .execute_clean(
            &[go_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("resolved installed mise go binary must succeed cleanly");
    assert_eq!(ok_sum.succeeded_count, 1);
    assert_eq!(ok_sum.failed_count, 0);
    assert!(!mod_root.exists());
    assert_eq!(
        std::fs::read_to_string(&args_marker)
            .expect("read args marker")
            .trim(),
        "clean -modcache"
    );
}

#[test]
fn mise_uid_ownership_enforced_unconditionally_including_root() {
    assert!(is_mise_uid_owner(0, 0));
    assert!(
        !is_mise_uid_owner(1000, 0),
        "elevated euid=0 must still reject non-root-owned mise directories/binaries"
    );
    assert!(is_mise_uid_owner(1000, 1000));
    assert!(!is_mise_uid_owner(0, 1000));
    assert!(!is_mise_uid_owner(1001, 1000));
}

#[cfg(unix)]
#[test]
fn mise_resolved_retry_prepends_version_bin_dir_for_sibling_wrapper_binaries() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let fake_shims = tmp.path().join("fake_shims");

    // 1. Verify symlinked `node/22.14.0/bin/npm -> ../lib/node_modules/npm/bin/npm-cli.js`
    //    resolves BOTH the canonical wrapper path AND the version `bin/` dir (not `npm/bin`).
    let node_ver_dir = home.join(".local/share/mise/installs/node/22.14.0");
    let node_bin_dir = node_ver_dir.join("bin");
    let npm_cli_path = node_ver_dir.join("lib/node_modules/npm/bin/npm-cli.js");
    write_test_executable(&node_bin_dir.join("node"), "#!/bin/sh\nexit 0\n");
    write_test_executable(&npm_cli_path, "#!/bin/sh\nexec node \"$@\"\n");
    symlink(
        "../lib/node_modules/npm/bin/npm-cli.js",
        node_bin_dir.join("npm"),
    )
    .expect("symlink bin/npm -> npm-cli.js");

    let resolved_npm =
        resolve_mise_installed_target_with("npm", &home, false, false, false, |_| None)
            .expect("must resolve symlinked npm wrapper");
    assert_eq!(
        resolved_npm.exe,
        std::fs::canonicalize(&npm_cli_path).expect("canon npm-cli.js")
    );
    assert_eq!(
        resolved_npm.bin_dir,
        Some(std::fs::canonicalize(&node_bin_dir).expect("canon node bin dir"))
    );

    // 2. End-to-end retry with an allowlisted CLI tool (`go clean -modcache`):
    //    Place failing unconfigured mise shims for BOTH `go` and its sibling helper `go-helper`
    //    ahead of PATH, and install `go` as a symlink `bin/go -> ../libexec/go-wrapper` that
    //    invokes `go-helper` via PATH (just like `npm-cli.js` invokes `#!/usr/bin/env node`).
    write_test_executable(
        &fake_shims.join("go"),
        "#!/bin/sh\n\
         echo 'mise ERROR No version is set for shim: go. Run `mise use -g go@1.27.5`.' >&2\n\
         exit 1\n",
    );
    write_test_executable(
        &fake_shims.join("go-helper"),
        "#!/bin/sh\n\
         echo 'mise ERROR No version is set for shim: go-helper.' >&2\n\
         exit 1\n",
    );

    let go_ver_dir = home.join(".local/share/mise/installs/go/1.27.5");
    let go_bin_dir = go_ver_dir.join("bin");
    let go_wrapper_path = go_ver_dir.join("libexec/go-wrapper");
    let mod_cache_dir = home.join("go/pkg/mod");
    std::fs::create_dir_all(&mod_cache_dir).expect("mkdir go modcache");
    std::fs::write(mod_cache_dir.join("entry.dat"), b"cached").expect("write cache file");

    let sibling_marker = tmp.path().join("sibling_helper_invoked.txt");
    write_test_executable(
        &go_bin_dir.join("go-helper"),
        &format!(
            "#!/bin/sh\n\
             printf '%s' \"$*\" > \"{}\"\n\
             rm -rf \"{}\"\n",
            sibling_marker.display(),
            mod_cache_dir.display(),
        ),
    );
    write_test_executable(
        &go_wrapper_path,
        "#!/bin/sh\n\
         exec go-helper \"$@\"\n",
    );
    symlink("../libexec/go-wrapper", go_bin_dir.join("go"))
        .expect("symlink bin/go -> ../libexec/go-wrapper");

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let go_item = CleanItem {
        id: "dev.go:modcache_mise_sibling_test".to_string(),
        cleaner_id: "dev.go".to_string(),
        label: "Go Module Cache (GOMODCACHE)".to_string(),
        path: mod_cache_dir.clone(),
        allowed_root: Some(home.join("go/pkg")),
        size_bytes: 512,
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

    let _path_guard = TestPathPrependGuard::prepend(&fake_shims);
    let summary = guard
        .execute_clean(
            &[go_item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        )
        .expect("mise retry with prepended bin/ must resolve sibling helper cleanly");
    assert_eq!(summary.succeeded_count, 1);
    assert_eq!(summary.failed_count, 0);
    assert!(!mod_cache_dir.exists());
    assert_eq!(
        std::fs::read_to_string(&sibling_marker).expect("read sibling helper marker"),
        "clean -modcache"
    );
}

fn long_macos_like_temp_dir() -> (TempDir, PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    // Pad >= 100 chars to mirror macOS `/private/var/folders/.../T/.tmpXXXXXX` depth on Linux.
    let nested = tmp.path().join(
        "private/var/folders/jn/h2s6tv791h76hrvb66f711gm0000gn/T/.tmpMacOsLikePad00000000000000000000000000",
    );
    std::fs::create_dir_all(&nested).expect("create long macOS-like temp subdir");
    (tmp, nested)
}

#[test]
fn format_cli_fallback_context_preserves_retry_reason_for_long_macos_and_windows_paths() {
    let initial_err = BroomieError::CommandFailed {
        program: "go".to_string(),
        reason: "mise ERROR No version is set for shim: go. Run `mise use -g go@1.27.5` to set a default.".to_string(),
    };
    for long_exe in [
        "/private/var/folders/jn/h2s6tv791h76hrvb66f711gm0000gn/T/.tmpEO4oHK/home/.local/share/mise/installs/go/1.27.5/bin/go",
        r"C:\Users\runneradmin\AppData\Local\Temp\.tmpLongWindowsDir\home\AppData\Local\mise\installs\go\1.27.5\bin\go.exe",
    ] {
        let retry_err = BroomieError::CommandFailed {
            program: long_exe.to_string(),
            reason: "go: simulated permission error".to_string(),
        };
        let context = format_cli_fallback_context(
            "go",
            &initial_err,
            Some(&(PathBuf::from(long_exe), retry_err)),
        );
        assert!(
            context.contains("mise ERROR No version is set for shim: go"),
            "missing initial mise shim error: {context}"
        );
        assert!(
            context.contains("simulated permission error"),
            "retry failure reason must not be truncated by duplicated exe path: {context}"
        );
        assert!(
            !context.contains("also failed: command `"),
            "retry detail must not duplicate the full executable path: {context}"
        );
    }
}

#[test]
fn long_macos_like_temp_dir_error_truncation_preserves_actionable_tails() {
    let (_tmp, long_dir) = long_macos_like_temp_dir();
    assert!(
        long_dir.to_string_lossy().chars().count() >= 100,
        "helper must exceed 100 chars: {}",
        long_dir.display()
    );
    let long_bin = long_dir.join("home/.local/share/mise/installs/go/1.27.5/bin/go");
    let long_target = long_dir.join("home/.aws/credentials");

    // 1. Non-CommandFailed initial & retry errors (`SafetyViolation(Io)`, `SafetyViolation(ProtectedPath)`, `BroomieError::Io`).
    let initial_io = BroomieError::SafetyViolation(SafetyError::Io {
        path: long_bin.clone(),
        source: std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "executable permission denied on shim fallback",
        ),
    });
    let retry_protected = BroomieError::SafetyViolation(SafetyError::ProtectedPath {
        path: long_target.clone(),
        reason: "protected entry encountered in cleanup root".to_string(),
    });
    let ctx_safety = format_cli_fallback_context(
        "go",
        &initial_io,
        Some(&(long_bin.clone(), retry_protected)),
    );
    assert!(
        ctx_safety.contains("executable permission denied on shim fallback"),
        "non-CommandFailed initial Io reason was crowded out by long path: {ctx_safety}"
    );
    assert!(
        ctx_safety.contains(".aws/credentials")
            && ctx_safety.contains("protected entry encountered in cleanup root"),
        "non-CommandFailed retry ProtectedPath reason was crowded out: {ctx_safety}"
    );

    // 2. Plain `BroomieError::Io` & `SafetyViolation(SymlinkEscape)` with embedded long paths.
    let raw_io = BroomieError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!("{}: operation not permitted by sandbox", long_bin.display()),
    ));
    let retry_escape = BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
        path: long_bin.clone(),
        target: long_target,
        allowed_root: long_dir.join("home/.local/share/mise/installs/go"),
    });
    let ctx_raw_io =
        format_cli_fallback_context("go", &raw_io, Some(&(long_bin.clone(), retry_escape)));
    assert!(
        ctx_raw_io.contains("operation not permitted by sandbox"),
        "BroomieError::Io trailing reason was crowded out by long path: {ctx_raw_io}"
    );
    assert!(
        ctx_raw_io.contains("symlink escape rejected") && ctx_raw_io.contains("outside"),
        "SymlinkEscape context was lost: {ctx_raw_io}"
    );

    // 3. `sanitize_cli_shim_error` with a >=100-char path prefix before the mise error tail.
    let shim_err = BroomieError::CommandFailed {
        program: "go".to_string(),
        reason: format!(
            "mise ERROR {}: No version is set for shim: go. Run `mise use -g go@1.27.5`.",
            long_dir.join("home/.config/mise/config.toml").display()
        ),
    };
    let sanitized = sanitize_cli_shim_error("go", shim_err);
    let sanitized_msg = sanitized.to_string();
    assert!(
        sanitized_msg.contains("No version is set for shim: go")
            && sanitized_msg.contains("mise use -g go@1.27.5"),
        "sanitize_cli_shim_error dropped trailing mise hint after long path: {sanitized_msg}"
    );
}

#[test]
fn path_starts_with_for_mode_and_mise_data_dirs_handle_windows_verbatim_and_case_on_linux() {
    // Windows mode: verbatim `\\?\`, drive-letter case mismatch, UNC, and boundary checks.
    assert!(path_starts_with_for_mode(
        Path::new(r"\\?\C:\Users\Alice\AppData\Local\mise\installs\go\1.27.5\bin"),
        Path::new(r"c:\users\alice\appdata\local\mise"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(path_starts_with_for_mode(
        Path::new(r"c:\users\alice\appdata\local\mise\installs\go"),
        Path::new(r"\\?\C:\Users\Alice\AppData\Local\mise"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(path_starts_with_for_mode(
        Path::new(r"\\?\UNC\Server\Share\mise\installs"),
        Path::new(r"\\server\share\mise"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"\\?\C:\Users\AliceExtra\mise"),
        Path::new(r"c:\users\alice"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"C:\Users\Alice\..\Bob\mise"),
        Path::new(r"c:\users\alice"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new("../etc"),
        Path::new("etc"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    // Bare drive-relative `C:` must be DriveRel, never DriveAbs (`C:\`).
    assert!(!path_starts_with_for_mode(
        Path::new(r"C:\Users\Alice"),
        Path::new("C:"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(path_starts_with_for_mode(
        Path::new("C:"),
        Path::new("C:"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new("C:Users\\Alice"),
        Path::new("C:"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    // Verbatim `\\?\` paths preserve trailing `.` / ` ` (distinct NTFS entry outside `C:\Users\Alice`).
    assert!(!path_starts_with_for_mode(
        Path::new(r"\\?\C:\Users\Alice."),
        Path::new(r"C:\Users\Alice"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"\\?\C:\Users\Alice.\mise"),
        Path::new(r"C:\Users\Alice"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"\\?\C:\Users\Alice "),
        Path::new(r"C:\Users\Alice"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(path_starts_with_for_mode(
        Path::new(r"\\?\C:\Users\Alice.\mise"),
        Path::new(r"\\?\C:\Users\Alice."),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    // UNC `..` traversal must never pop `server` or `share` past the share root.
    assert!(!path_starts_with_for_mode(
        Path::new(r"\\server\share\..\..\other\share"),
        Path::new(r"\\other\share"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"\\server\share\..\other_share\file"),
        Path::new(r"\\server\other_share"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"\\server\share"),
        Path::new(r"\\server\share\..\..\server\share"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(path_starts_with_for_mode(
        Path::new(r"\\server\share\..\..\server\share"),
        Path::new(r"\\server\share\server\share"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"\\server\share\vault\..\..\victim.txt"),
        Path::new(r"\\server\share\vault"),
        PathMatchMode::WindowsCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"\\server\share\.."),
        Path::new(r"\\server\share\sub"),
        PathMatchMode::WindowsCaseInsensitive,
    ));

    // macOS mode: case-insensitive on `/` components, but `\` and trailing `.`/` ` stay literal
    // (must never bypass `allowed_root` via sibling `/tmp/allowed\escape`).
    assert!(path_starts_with_for_mode(
        Path::new("/Users/Alice/foo"),
        Path::new("/users/alice"),
        PathMatchMode::MacosCaseInsensitive,
    ));
    assert!(path_starts_with_for_mode(
        Path::new(r"/tmp/allowed/sub\dir"),
        Path::new("/tmp/allowed"),
        PathMatchMode::MacosCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"/tmp/allowed\escape"),
        Path::new("/tmp/allowed"),
        PathMatchMode::MacosCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new("/tmp/allowed."),
        Path::new("/tmp/allowed"),
        PathMatchMode::MacosCaseInsensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new("/Users/Alice/../Bob/mise"),
        Path::new("/users/alice"),
        PathMatchMode::MacosCaseInsensitive,
    ));

    // Linux case-sensitive mode: never weaken case sensitivity, keep `\` literal, reject `..` escape.
    assert!(!path_starts_with_for_mode(
        Path::new("/tmp/Home/mise"),
        Path::new("/tmp/home"),
        PathMatchMode::LinuxCaseSensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new("/tmp/home/../other/mise"),
        Path::new("/tmp/home"),
        PathMatchMode::LinuxCaseSensitive,
    ));
    assert!(!path_starts_with_for_mode(
        Path::new(r"/tmp/allowed\escape"),
        Path::new("/tmp/allowed"),
        PathMatchMode::LinuxCaseSensitive,
    ));

    // Empty paths must return `false` consistently across all modes.
    for mode in [
        PathMatchMode::LinuxCaseSensitive,
        PathMatchMode::MacosCaseInsensitive,
        PathMatchMode::WindowsCaseInsensitive,
    ] {
        assert!(!path_starts_with_for_mode(
            Path::new(""),
            Path::new(""),
            mode
        ));
        assert!(!path_starts_with_for_mode(
            Path::new("/tmp"),
            Path::new(""),
            mode
        ));
        assert!(!path_starts_with_for_mode(
            Path::new(""),
            Path::new("/tmp"),
            mode
        ));
    }

    // `collect_mise_data_dirs` with `scope_env_to_home = true` accepts Windows case/verbatim
    // matches under `home` and rejects paths outside `home`.
    let win_home = Path::new(r"\\?\C:\Users\Alice");
    let dirs = collect_mise_data_dirs(win_home, true, true, false, |key| match key {
        "MISE_DATA_DIR" => Some(std::ffi::OsString::from(r"c:\users\alice\custom\mise")),
        "XDG_DATA_HOME" => Some(std::ffi::OsString::from(r"c:\users\bob\xdg")),
        "LOCALAPPDATA" => Some(std::ffi::OsString::from(
            r"\\?\C:\USERS\ALICE\AppData\Local",
        )),
        _ => None,
    });
    assert!(
        dirs.contains(&PathBuf::from(r"c:\users\alice\custom\mise")),
        "scoped MISE_DATA_DIR with drive-case/verbatim difference must be accepted: {dirs:?}"
    );
    assert!(
        !dirs.iter().any(|d| d.to_string_lossy().contains("bob")),
        "out-of-home XDG_DATA_HOME must still be rejected: {dirs:?}"
    );
    assert!(
        dirs.contains(&PathBuf::from(r"\\?\C:\USERS\ALICE\AppData\Local").join("mise")),
        "scoped LOCALAPPDATA under verbatim home must be accepted: {dirs:?}"
    );

    // macOS `collect_mise_data_dirs` accepts case-folded descendants under `home` but rejects
    // sibling paths using literal `\` (e.g. `/Users/alice\evil`).
    let mac_home = Path::new("/Users/Alice");
    let mac_dirs = collect_mise_data_dirs(mac_home, true, false, true, |key| match key {
        "MISE_DATA_DIR" => Some(std::ffi::OsString::from(r"/Users/alice\evil")),
        "XDG_DATA_HOME" => Some(std::ffi::OsString::from("/users/alice/.config-data")),
        _ => None,
    });
    assert!(
        !mac_dirs
            .iter()
            .any(|d| d.to_string_lossy().contains("evil")),
        "macOS scoped MISE_DATA_DIR with literal backslash sibling must be rejected: {mac_dirs:?}"
    );
    assert!(
        mac_dirs.contains(&PathBuf::from("/users/alice/.config-data").join("mise")),
        "macOS scoped XDG_DATA_HOME with case-only difference must be accepted: {mac_dirs:?}"
    );

    // `is_absolute_for_mode` must be strictly pure and independent of the host OS.
    assert!(is_absolute_for_mode(Path::new("/Users/alice/mise"), false));
    assert!(!is_absolute_for_mode(Path::new("/Users/alice/mise"), true));
    assert!(is_absolute_for_mode(
        Path::new(r"C:\Users\Alice\mise"),
        true
    ));
    assert!(!is_absolute_for_mode(
        Path::new(r"C:\Users\Alice\mise"),
        false
    ));
    assert!(is_absolute_for_mode(
        Path::new(r"\\server\share\mise"),
        true
    ));
    assert!(!is_absolute_for_mode(
        Path::new(r"\\server\share\mise"),
        false
    ));
    assert!(!is_absolute_for_mode(Path::new("C:relative"), true));
    assert!(!is_absolute_for_mode(Path::new("relative/path"), false));

    // `collect_mise_data_dirs` rejects POSIX env paths in `windows_mode = true` and Windows
    // drive/UNC env paths in `windows_mode = false`, regardless of host OS.
    let win_rejects_posix = collect_mise_data_dirs(
        Path::new(r"C:\Users\Alice"),
        false,
        true,
        false,
        |key| match key {
            "MISE_DATA_DIR" => Some(std::ffi::OsString::from("/tmp/posix_mise")),
            "XDG_DATA_HOME" => Some(std::ffi::OsString::from("/tmp/posix_xdg")),
            "LOCALAPPDATA" => Some(std::ffi::OsString::from("/tmp/posix_localappdata")),
            _ => None,
        },
    );
    assert!(
        !win_rejects_posix
            .iter()
            .any(|d| d.to_string_lossy().starts_with("/tmp/posix_")),
        "windows_mode=true must reject POSIX env paths: {win_rejects_posix:?}"
    );

    let posix_rejects_windows = collect_mise_data_dirs(
        Path::new("/Users/alice"),
        false,
        false,
        false,
        |key| match key {
            "MISE_DATA_DIR" => Some(std::ffi::OsString::from(r"C:\Users\Alice\mise")),
            "XDG_DATA_HOME" => Some(std::ffi::OsString::from(r"C:\Users\Alice\xdg")),
            _ => None,
        },
    );
    assert!(
        !posix_rejects_windows
            .iter()
            .any(|d| d.to_string_lossy().contains(r"C:\")),
        "windows_mode=false must reject Windows drive env paths: {posix_rejects_windows:?}"
    );
}

#[test]
fn compact_path_display_handles_multibyte_utf8_at_byte_8_without_panicking() {
    // Byte index 8 lands mid-char in each path:
    // - `/Users/đức/...`: `/Users/` (7B) + `đ` (bytes 7..9)
    // - `/home/日本語/...`: `/home/` (6B) + `日` (bytes 6..9)
    // - `C:\日本語\...`: `C:\` (3B) + `日` (3B) + `本` (bytes 6..9)
    let paths = [
        Path::new(
            "/Users/đức/Library/Caches/some-really-long-cache-directory-name/subdir/item.bin",
        ),
        Path::new("/home/日本語/very/long/cache/directory/path/for/broomie/testing/artifact.tmp"),
        Path::new(
            r"C:\日本語\Users\LongDirectoryName\AppData\Local\Temp\broomie\cache\payload.dat",
        ),
    ];
    for path in paths {
        let compacted = compact_path_display(path, 48);
        assert!(
            compacted.chars().count() <= 48,
            "compacted path exceeded max_chars: {compacted:?}"
        );
        let embedded = compact_embedded_long_paths(&format!(
            "cannot remove {} because target is busy",
            path.display()
        ));
        assert!(
            embedded.contains("cannot remove ") && embedded.contains(" because target is busy"),
            "compact_embedded_long_paths mangled surrounding error text: {embedded:?}"
        );
    }
}

#[test]
fn safety_guard_hard_blocks_messenger_databases_keys_cookies_and_local_storage() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();

    let blocked_paths = [
        home.join(".local/share/TelegramDesktop/tdata/key_datas"),
        home.join(".local/share/TelegramDesktop/tdata/user_data/cache/sneaky.db"),
        home.join(".local/share/TelegramDesktop/tdata/user_data/cache/state.sqlite3"),
        home.join(".local/share/TelegramDesktop/tdata/user_data/cache/state.db-wal"),
        home.join(".local/share/TelegramDesktop/tdata/user_data/cache/state.db-shm"),
        home.join(".config/Slack/Cookies"),
        home.join(".config/Slack/Local Storage/leveldb/000003.log"),
        home.join(".config/discord/Local Storage/leveldb/000005.ldb"),
        home.join("Library/Messages/chat.db"),
        home.join("Documents/WeChat Files/wxid_1/Msg/MSG0.db"),
    ];
    for p in &blocked_paths {
        assert!(
            guard.is_protected_path(p),
            "SafetyGuard must hard-block messenger artifact {}",
            p.display()
        );
    }

    let items: Vec<CleanItem> = blocked_paths
        .iter()
        .enumerate()
        .map(|(i, p)| {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, b"secret-db").expect("write");
            CleanItem {
                id: format!("test:msg:{i}"),
                cleaner_id: "system.messenger_cache".to_string(),
                label: "Forbidden Messenger Artifact".to_string(),
                path: p.clone(),
                allowed_root: p.parent().map(Path::to_path_buf),
                size_bytes: 9,
                file_count: 1,
                category: CleanerCategory::App,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            }
        })
        .collect();

    for item in &items {
        let res = guard.execute_clean(
            std::slice::from_ref(item),
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &CancellationToken::new(),
        );
        assert!(
            matches!(res, Err(BroomieError::SafetyViolation(_))),
            "expected SafetyViolation for blocked item {}: {res:?}",
            item.path.display()
        );
    }
    for p in &blocked_paths {
        assert!(
            p.exists(),
            "protected file must remain on disk: {}",
            p.display()
        );
    }
}
