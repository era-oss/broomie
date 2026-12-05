use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use broomie_cleaners::system::{
    CommonSystemCleaner, LinuxTempRootKind, LinuxTempRootSpec, collect_linux_tmp_candidates,
    collect_linux_tmp_candidates_with_roots, default_linux_temp_roots,
    scan_linux_tmp_items_with_roots,
};
use broomie_cleaners::{CleanerCategory, CleanerModule, RiskLevel, ScanContext};
use broomie_platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    StandardPaths,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn write_bytes(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent()
        && let Err(err) = fs::create_dir_all(parent)
    {
        panic!("create parent dirs for {}: {err}", path.display());
    }
    if let Err(err) = fs::write(path, content) {
        panic!("write test file {}: {err}", path.display());
    }
}

fn set_age_secs(path: &Path, age_secs: u64) {
    let target = SystemTime::now() - Duration::from_secs(age_secs);
    let file = match OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(err) => panic!("open file {} for mtime: {err}", path.display()),
    };
    if let Err(err) = file.set_modified(target) {
        panic!("set file modified time for {}: {err}", path.display());
    }
}

fn set_dir_mtime_secs(dir: &Path, age_secs: u64) {
    let target = SystemTime::now() - Duration::from_secs(age_secs);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let f = match OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)
        {
            Ok(f) => f,
            Err(err) => panic!("open dir {} for mtime on Windows: {err}", dir.display()),
        };
        if let Err(err) = f.set_modified(target) {
            panic!("set dir modified time for {}: {err}", dir.display());
        }
    }
    #[cfg(not(windows))]
    {
        let f = match fs::File::open(dir) {
            Ok(f) => f,
            Err(err) => panic!("open dir {} for mtime: {err}", dir.display()),
        };
        if let Err(err) = f.set_modified(target) {
            panic!("set dir modified time for {}: {err}", dir.display());
        }
    }
}

fn age_tree_days(root: &Path, days: u64) {
    let secs = days * 86_400;
    let mut stack = vec![root.to_path_buf()];
    let mut dirs = Vec::new();
    while let Some(cur) = stack.pop() {
        dirs.push(cur.clone());
        if let Ok(entries) = fs::read_dir(&cur) {
            for entry in entries.flatten() {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push(p);
                } else if meta.is_file() {
                    set_age_secs(&p, secs);
                } else {
                    #[cfg(unix)]
                    {
                        use nix::fcntl::AT_FDCWD;
                        use nix::sys::stat::{UtimensatFlags, utimensat};
                        use nix::sys::time::TimeSpec;
                        if let Ok(dur) = (SystemTime::now() - Duration::from_secs(secs))
                            .duration_since(SystemTime::UNIX_EPOCH)
                        {
                            let ts = TimeSpec::new(dur.as_secs() as i64, 0);
                            if let Err(err) =
                                utimensat(AT_FDCWD, &p, &ts, &ts, UtimensatFlags::NoFollowSymlink)
                            {
                                panic!("utimensat failed for {}: {err}", p.display());
                            }
                        }
                    }
                }
            }
        }
    }
    for dir in dirs.into_iter().rev() {
        set_dir_mtime_secs(&dir, secs);
    }
}

#[test]
fn tier1_safe_vs_tier2_moderate_classification_and_selection_defaults() {
    let td = TempDir::new().expect("tempdir");
    let home = td.path().join("home");
    let sys_tmp = td.path().join("sys_tmp");
    let var_tmp = td.path().join("var_tmp");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&sys_tmp).expect("mkdir sys_tmp");
    fs::create_dir_all(&var_tmp).expect("mkdir var_tmp");

    let paths = StandardPaths::for_home(home);

    // Tier 1 artifacts in /tmp (aged 2d >= 24h)
    let go_build = sys_tmp.join("go-build3284055242/00/obj.a");
    let node_cache = sys_tmp.join("node-compile-cache/v22/chunk.bin");
    let uv_cache = sys_tmp.join("uv-cache-1/wheel.whl");
    let config_yaml = sys_tmp.join("config-processed-1234.yaml");
    let cursor_logs = sys_tmp.join("cursor-agent-logs-1000/run.log");
    let devin_overflow = sys_tmp.join("devin-overflows-1000/out.txt");
    let broomie_tmp = sys_tmp.join("broomie-export-1/out.csv");
    for p in [
        &go_build,
        &node_cache,
        &uv_cache,
        &config_yaml,
        &cursor_logs,
        &devin_overflow,
        &broomie_tmp,
    ] {
        write_bytes(p, b"tier1");
    }

    // Tier 2 stale user-owned entries in /tmp (aged 2d >= 24h)
    let stale_file = sys_tmp.join("old-export-dump.json");
    let stale_dir = sys_tmp.join("bc-docker-smoke-jwNFeH/out.txt");
    write_bytes(&stale_file, b"tier2-file");
    write_bytes(&stale_dir, b"tier2-dir");

    // Tier 1 and Tier 2 in /var/tmp (aged 8d >= 7d)
    let var_tier1 = var_tmp.join("tmp.varartifact");
    let var_tier2 = var_tmp.join("stale-var-bundle.tar");
    write_bytes(&var_tier1, b"var-tier1");
    write_bytes(&var_tier2, b"var-tier2");

    age_tree_days(&sys_tmp, 2);
    age_tree_days(&var_tmp, 8);

    let roots = vec![
        LinuxTempRootSpec {
            path: sys_tmp.clone(),
            kind: LinuxTempRootKind::SystemTmp,
        },
        LinuxTempRootSpec {
            path: var_tmp.clone(),
            kind: LinuxTempRootKind::VarTmp,
        },
    ];
    let items = scan_linux_tmp_items_with_roots(
        &paths,
        &roots,
        Some(&HashSet::new()),
        &[],
        &CancellationToken::new(),
    )
    .expect("scan linux tmp items");

    let by_name = |name: &str| {
        items
            .iter()
            .find(|i| i.path.file_name().and_then(|n| n.to_str()) == Some(name))
    };

    for safe_name in [
        "go-build3284055242",
        "node-compile-cache",
        "uv-cache-1",
        "config-processed-1234.yaml",
        "cursor-agent-logs-1000",
        "devin-overflows-1000",
        "broomie-export-1",
    ] {
        let item = by_name(safe_name).unwrap_or_else(|| panic!("missing Tier 1 item {safe_name}"));
        assert_eq!(item.risk, RiskLevel::Safe, "{safe_name} must be Safe");
        assert!(
            item.selected_by_default,
            "{safe_name} must be selected_by_default"
        );
        assert_eq!(item.category, CleanerCategory::System);
        assert_eq!(item.cleaner_id, "system.common");
        assert_eq!(item.allowed_root.as_deref(), Some(sys_tmp.as_path()));
        assert!(
            item.label
                .starts_with(&format!("Linux /tmp Temporary Files — {safe_name}")),
            "unexpected label: {}",
            item.label
        );
        let notes = item.notes.as_deref().unwrap_or("");
        assert!(notes.contains("/proc") && notes.contains(">=24h"));
    }

    for mod_name in ["old-export-dump.json", "bc-docker-smoke-jwNFeH"] {
        let item = by_name(mod_name).unwrap_or_else(|| panic!("missing Tier 2 item {mod_name}"));
        assert_eq!(
            item.risk,
            RiskLevel::Moderate,
            "{mod_name} must be Moderate"
        );
        assert!(
            !item.selected_by_default,
            "{mod_name} must NOT be selected_by_default"
        );
        assert_eq!(item.allowed_root.as_deref(), Some(sys_tmp.as_path()));
        assert_eq!(item.label, format!("Linux /tmp Stale Entry — {mod_name}"));
        let notes = item.notes.as_deref().unwrap_or("");
        assert!(notes.contains("User-owned") && notes.contains(">=24h") && notes.contains("/proc"));
    }

    let vt1 = by_name("tmp.varartifact").expect("var tmp tier1");
    assert_eq!(vt1.risk, RiskLevel::Safe);
    assert!(vt1.selected_by_default);
    assert_eq!(vt1.allowed_root.as_deref(), Some(var_tmp.as_path()));
    assert_eq!(
        vt1.label,
        "Linux /var/tmp Temporary Files — tmp.varartifact"
    );

    let vt2 = by_name("stale-var-bundle.tar").expect("var tmp tier2");
    assert_eq!(vt2.risk, RiskLevel::Moderate);
    assert!(!vt2.selected_by_default);
    assert_eq!(vt2.allowed_root.as_deref(), Some(var_tmp.as_path()));
    assert_eq!(
        vt2.label,
        "Linux /var/tmp Stale Entry — stale-var-bundle.tar"
    );
    let vt2_notes = vt2.notes.as_deref().unwrap_or("");
    assert!(vt2_notes.contains(">=7d") && vt2_notes.contains("/proc"));
}

#[test]
fn age_thresholds_24h_for_tmp_and_7d_for_var_tmp_including_nested_fresh_files() {
    let td = TempDir::new().expect("tempdir");
    let home = td.path().join("home");
    let sys_tmp = td.path().join("sys_tmp");
    let var_tmp = td.path().join("var_tmp");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&sys_tmp).expect("mkdir sys_tmp");
    fs::create_dir_all(&var_tmp).expect("mkdir var_tmp");

    let paths = StandardPaths::for_home(home);

    // 1. /tmp: 12h fresh excluded, 2d stale included
    let fresh_tmp = sys_tmp.join("fresh.tmp");
    let stale_tmp = sys_tmp.join("stale.tmp");
    write_bytes(&fresh_tmp, b"fresh");
    write_bytes(&stale_tmp, b"stale");
    set_age_secs(&fresh_tmp, 12 * 3_600);
    set_age_secs(&stale_tmp, 2 * 86_400);

    // 2. /tmp directory aged 5 days at top-level, with a nested freshly-modified file
    let active_subtree = sys_tmp.join("cargo-active-subtree");
    let deep_fresh = active_subtree.join("sub/nested/fresh.o");
    write_bytes(&deep_fresh, b"fresh-obj");
    age_tree_days(&active_subtree, 5);
    // Touch leaf to current time, then reset parent dirs back to 5d so only leaf is fresh.
    set_age_secs(&deep_fresh, 60);
    set_dir_mtime_secs(&active_subtree.join("sub/nested"), 5 * 86_400);
    set_dir_mtime_secs(&active_subtree.join("sub"), 5 * 86_400);
    set_dir_mtime_secs(&active_subtree, 5 * 86_400);

    // 3. /tmp deep directory (>3 levels deep and >512 files, simulating real go-build*)
    let deep_go = sys_tmp.join("go-build999999/a/b/c/d");
    for idx in 0..600 {
        write_bytes(&deep_go.join(format!("obj_{idx:03}.a")), b"g");
    }
    age_tree_days(&sys_tmp.join("go-build999999"), 2);

    // 4. /var/tmp: 3d old skipped (<7d), 8d old included (>=7d), 10d dir with 3d nested file skipped
    let var_3d = var_tmp.join("too-young.tmp");
    let var_8d = var_tmp.join("old-enough.tmp");
    let var_nested_dir = var_tmp.join("npm-var-nested");
    let var_nested_3d = var_nested_dir.join("sub/recent.tgz");
    write_bytes(&var_3d, b"3d");
    write_bytes(&var_8d, b"8d");
    write_bytes(&var_nested_3d, b"3d-nested");
    set_age_secs(&var_3d, 3 * 86_400);
    set_age_secs(&var_8d, 8 * 86_400);
    age_tree_days(&var_nested_dir, 10);
    set_age_secs(&var_nested_3d, 3 * 86_400);
    set_dir_mtime_secs(&var_nested_dir.join("sub"), 10 * 86_400);
    set_dir_mtime_secs(&var_nested_dir, 10 * 86_400);

    let roots = vec![
        LinuxTempRootSpec {
            path: sys_tmp.clone(),
            kind: LinuxTempRootKind::SystemTmp,
        },
        LinuxTempRootSpec {
            path: var_tmp.clone(),
            kind: LinuxTempRootKind::VarTmp,
        },
    ];
    let cands = collect_linux_tmp_candidates_with_roots(&paths, &roots, Some(&HashSet::new()));
    let paths_found: Vec<&Path> = cands.iter().map(|c| c.path.as_path()).collect();

    assert!(!paths_found.contains(&fresh_tmp.as_path()));
    assert!(paths_found.contains(&stale_tmp.as_path()));
    assert!(
        !paths_found.contains(&active_subtree.as_path()),
        "directory with fresh nested file must be rejected"
    );
    assert!(
        paths_found.contains(&sys_tmp.join("go-build999999").as_path()),
        "deep/large aged go-build* tree (>3 depth, >512 files) must be accepted"
    );
    assert!(
        !paths_found.contains(&var_3d.as_path()),
        "/var/tmp entry aged 3d (<7d) must be excluded"
    );
    assert!(
        paths_found.contains(&var_8d.as_path()),
        "/var/tmp entry aged 8d (>=7d) must be included"
    );
    assert!(
        !paths_found.contains(&var_nested_dir.as_path()),
        "/var/tmp directory with 3d nested file (<7d) must be excluded"
    );
}

#[test]
fn protected_ipc_runtime_denylist_and_special_file_guards_exclude_unsafe_entries() {
    let td = TempDir::new().expect("tempdir");
    let home = td.path().join("home");
    let sys_tmp = td.path().join("sys_tmp");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&sys_tmp).expect("mkdir sys_tmp");
    let paths = StandardPaths::for_home(home);

    let protected_names = [
        ".X11-unix",
        ".ICE-unix",
        ".XIM-unix",
        ".font-unix",
        ".orca-daemon-1000",
        "systemd-private-6e4299-polkit.service-abc",
        "snap-private-tmp",
        "ssh-XXXXXX",
        "wayland-0",
        "dbus-1234",
        "orbit-user",
        "pulse-PKdhtXMmr18n",
        "pipewire-0",
        "tmux-1000",
        "screen-S-user",
        "gpg-XXXXXX",
        "nvim.user",
        "viminfo",
        "emacs1000",
        "vscode-typescript1000",
        "code-stable-123",
        "sddm-auth-1",
        "gdm-auth-1",
        "xauth-1000-0",
        "hyprland-1",
        "sway-ipc",
        "kde-user",
        "plasma-csd",
        "kio_123",
        "keyring-abc",
        "runtime-user",
        "agentkit-session-v2",
        "TemporaryItems",
        "com.apple.launchd",
        "custom.sock",
        "daemon.socket",
        "worker.pid",
        "uv-9af1fed8a19db3a5.lock",
        "lock.4242",
    ];

    for name in protected_names {
        let p = sys_tmp.join(name);
        if name.starts_with('.') || name.starts_with("systemd-") || name == "snap-private-tmp" {
            write_bytes(&p.join("data"), b"protected-dir");
        } else {
            write_bytes(&p, b"protected-file");
        }
    }

    // Directory containing .env and directory containing .git
    let dir_with_env = sys_tmp.join("scratch-with-env");
    write_bytes(&dir_with_env.join(".env"), b"SECRET=1");
    let dir_with_git = sys_tmp.join("scratch-with-git");
    write_bytes(&dir_with_git.join(".git/HEAD"), b"ref: refs/heads/main\n");

    // Control entry that MUST pass
    let control_safe = sys_tmp.join("tmp.safe_control");
    write_bytes(&control_safe, b"safe");

    age_tree_days(&sys_tmp, 10);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let outside = td.path().join("outside-file.txt");
        write_bytes(&outside, b"outside");
        let top_symlink = sys_tmp.join("symlinked.tmp");
        symlink(&outside, &top_symlink).expect("top symlink");

        let top_fifo = sys_tmp.join("pipe.tmp");
        nix::unistd::mkfifo(&top_fifo, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");

        let top_sock = sys_tmp.join("listener.tmp");
        let _top_listener = UnixListener::bind(&top_sock).expect("bind top sock");

        let dir_with_fifo = sys_tmp.join("dir-with-fifo");
        fs::create_dir_all(dir_with_fifo.join("sub")).expect("mkdir fifo sub");
        nix::unistd::mkfifo(
            &dir_with_fifo.join("sub/ipc"),
            nix::sys::stat::Mode::S_IRWXU,
        )
        .expect("nested mkfifo");
        age_tree_days(&dir_with_fifo, 10);

        let dir_with_sock = sys_tmp.join("dir-with-sock");
        fs::create_dir_all(dir_with_sock.join("sub")).expect("mkdir sock dir");
        let _nested_listener =
            UnixListener::bind(dir_with_sock.join("sub/svc")).expect("bind nested sock");
        age_tree_days(&dir_with_sock, 10);

        let dir_with_etc_link = sys_tmp.join("dir-with-etc-link");
        fs::create_dir_all(&dir_with_etc_link).expect("mkdir etc link dir");
        if Path::new("/etc").exists() {
            symlink("/etc", dir_with_etc_link.join("etc_alias")).expect("symlink /etc");
        }
        write_bytes(&dir_with_etc_link.join("ok.txt"), b"ok");
        age_tree_days(&dir_with_etc_link, 10);
    }

    let roots = vec![LinuxTempRootSpec {
        path: sys_tmp.clone(),
        kind: LinuxTempRootKind::SystemTmp,
    }];
    let cands = collect_linux_tmp_candidates_with_roots(&paths, &roots, Some(&HashSet::new()));
    assert_eq!(
        cands.iter().map(|c| c.path.clone()).collect::<Vec<_>>(),
        vec![control_safe]
    );
}

#[test]
fn open_file_exclusion_with_injected_proc_paths_works_cross_platform() {
    let td = TempDir::new().expect("tempdir");
    let home = td.path().join("home");
    let sys_tmp = td.path().join("sys_tmp");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&sys_tmp).expect("mkdir sys_tmp");
    let paths = StandardPaths::for_home(home);

    let active_file = sys_tmp.join("active_file.tmp");
    let active_mapped = sys_tmp.join("active_mapped.bin");
    let active_dir = sys_tmp.join("cargo-active-proc");
    let active_descendant = active_dir.join("sub/nested/open.db");
    let idle_dir = sys_tmp.join("cargo-idle-proc/sub/artifact.o");

    write_bytes(&active_file, b"open-fd");
    write_bytes(&active_mapped, b"mapped-so");
    write_bytes(&active_descendant, b"open-descendant");
    write_bytes(&idle_dir, b"idle");
    age_tree_days(&sys_tmp, 5);

    let mut open_paths = HashSet::new();
    open_paths.insert(active_file.clone());
    open_paths.insert(PathBuf::from(format!(
        "{} (deleted)",
        active_mapped.display()
    )));
    open_paths.insert(active_descendant);

    let roots = vec![LinuxTempRootSpec {
        path: sys_tmp.clone(),
        kind: LinuxTempRootKind::SystemTmp,
    }];
    let cands = collect_linux_tmp_candidates_with_roots(&paths, &roots, Some(&open_paths));
    let found: Vec<&Path> = cands.iter().map(|c| c.path.as_path()).collect();

    assert!(!found.contains(&active_file.as_path()));
    assert!(!found.contains(&active_mapped.as_path()));
    assert!(!found.contains(&active_dir.as_path()));
    assert_eq!(found, vec![sys_tmp.join("cargo-idle-proc").as_path()]);
}

#[cfg(target_os = "linux")]
#[test]
fn live_linux_proc_check_protects_open_fd_until_closed() {
    let td = TempDir::new().expect("tempdir");
    let home = td.path().join("home");
    let sys_tmp = td.path().join("sys_tmp");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&sys_tmp).expect("mkdir sys_tmp");
    let paths = StandardPaths::for_home(home);

    let target = sys_tmp.join("broomie-live-proc.tmp");
    write_bytes(&target, b"live-open");
    age_tree_days(&sys_tmp, 3);

    let roots = vec![LinuxTempRootSpec {
        path: sys_tmp,
        kind: LinuxTempRootKind::SystemTmp,
    }];

    {
        let _open_handle = fs::File::open(&target).expect("open file fd");
        let while_open = collect_linux_tmp_candidates_with_roots(&paths, &roots, None);
        assert!(
            !while_open.iter().any(|c| c.path == target),
            "file with live open FD in /proc must be skipped"
        );
    }

    let after_close = collect_linux_tmp_candidates_with_roots(&paths, &roots, None);
    assert!(
        after_close.iter().any(|c| c.path == target),
        "aged file must be discovered once FD is closed"
    );
}

#[test]
fn multi_root_dedup_prevents_duplicates_when_temp_dir_aliases_tmp_or_var_tmp() {
    let td = TempDir::new().expect("tempdir");
    let home = td.path().join("home");
    let sys_tmp = td.path().join("sys_tmp");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&sys_tmp).expect("mkdir sys_tmp");
    let paths = StandardPaths::for_home(home);

    let item = sys_tmp.join("tmp.dedup_me");
    write_bytes(&item, b"dedup");
    age_tree_days(&sys_tmp, 3);

    let roots = vec![
        LinuxTempRootSpec {
            path: sys_tmp.clone(),
            kind: LinuxTempRootKind::UserTempDir,
        },
        LinuxTempRootSpec {
            path: sys_tmp.clone(),
            kind: LinuxTempRootKind::SystemTmp,
        },
    ];
    #[cfg(unix)]
    let roots = {
        let mut roots = roots;
        let alias_tmp = td.path().join("alias_tmp");
        std::os::unix::fs::symlink(&sys_tmp, &alias_tmp).expect("symlink alias_tmp");
        roots.push(LinuxTempRootSpec {
            path: alias_tmp,
            kind: LinuxTempRootKind::SystemTmp,
        });
        roots
    };

    let cands = collect_linux_tmp_candidates_with_roots(&paths, &roots, Some(&HashSet::new()));
    assert_eq!(cands.len(), 1, "duplicate roots must emit entry only once");
    assert_eq!(cands[0].path, item);

    // Check default_linux_temp_roots when temp_dir == /tmp vs /var/tmp
    if Path::new("/tmp").is_dir() {
        let mut p_tmp = paths.clone();
        p_tmp.temp_dir = PathBuf::from("/tmp");
        let resolved_roots = default_linux_temp_roots(&p_tmp);
        let tmp_count = resolved_roots
            .iter()
            .filter(|r| r.kind == LinuxTempRootKind::SystemTmp)
            .count();
        assert_eq!(tmp_count, 1);
    }

    if Path::new("/var/tmp").is_dir() {
        let mut p_var = paths;
        p_var.temp_dir = PathBuf::from("/var/tmp");
        let resolved_roots = default_linux_temp_roots(&p_var);
        assert_eq!(resolved_roots[0].kind, LinuxTempRootKind::VarTmp);
    }
}

#[tokio::test]
async fn common_system_cleaner_respects_excludes_and_windows_boundary() {
    let td = TempDir::new().expect("tempdir");
    let home = td.path().join("home");
    let paths = StandardPaths::for_home(home);

    let keep_tmp = paths.temp_dir.join("keep_me.tmp");
    let clean_tmp = paths.temp_dir.join("clean_me.tmp");
    write_bytes(&keep_tmp, b"keep");
    write_bytes(&clean_tmp, b"clean");
    age_tree_days(&paths.temp_dir, 3);

    // Collect pure candidates on custom UserTempDir (not real host home)
    assert_eq!(collect_linux_tmp_candidates(&paths).len(), 2);

    let inspector = MockProcessBackend::new(Vec::new(), 1);
    let linux_profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "linux-tmp-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let excludes = vec!["keep_me.tmp".to_string()];
    let linux_ctx = ScanContext {
        profile: &linux_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &excludes,
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    let items = CommonSystemCleaner
        .scan(&linux_ctx, &CancellationToken::new())
        .await
        .expect("scan linux common");
    assert!(items.iter().any(|i| i.path == clean_tmp));
    assert!(!items.iter().any(|i| i.path == keep_tmp));

    let win_profile = PlatformProfile {
        os: OsKind::Windows {
            build: "26100".to_string(),
        },
        ..linux_profile
    };
    let win_ctx = ScanContext {
        profile: &win_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let win_items = CommonSystemCleaner
        .scan(&win_ctx, &CancellationToken::new())
        .await
        .expect("scan windows common");
    assert!(!win_items.iter().any(|i| i.path == clean_tmp));
}

#[test]
fn tmpdir_subdir_inside_tmp_is_not_deleted_wholesale() {
    let td = TempDir::new().expect("tempdir");
    let home = td.path().join("home");
    let sys_tmp = td.path().join("sys_tmp");
    let custom_tmpdir = sys_tmp.join("user-session-tmp");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&custom_tmpdir).expect("mkdir custom_tmpdir");

    let mut paths = StandardPaths::for_home(home);
    paths.temp_dir = custom_tmpdir.clone();

    let inner_stale = custom_tmpdir.join("stale.tmp");
    let outer_stale = sys_tmp.join("tmp.outer");
    write_bytes(&inner_stale, b"inner");
    write_bytes(&outer_stale, b"outer");
    age_tree_days(&sys_tmp, 3);

    let roots = vec![
        LinuxTempRootSpec {
            path: custom_tmpdir.clone(),
            kind: LinuxTempRootKind::UserTempDir,
        },
        LinuxTempRootSpec {
            path: sys_tmp,
            kind: LinuxTempRootKind::SystemTmp,
        },
    ];
    let cands = collect_linux_tmp_candidates_with_roots(&paths, &roots, Some(&HashSet::new()));
    let found: Vec<&Path> = cands.iter().map(|c| c.path.as_path()).collect();

    assert!(
        !found.contains(&custom_tmpdir.as_path()),
        "paths.temp_dir subdirectory inside /tmp must never be offered for whole-dir deletion"
    );
    assert!(found.contains(&inner_stale.as_path()));
    assert!(found.contains(&outer_stale.as_path()));
}
