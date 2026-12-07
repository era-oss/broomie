#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::cmp::Ordering;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
use broomie_cleaners::CleanMethod;
use broomie_cleaners::dev::git_hygiene::{
    AgentWorktreeCreateRequest, GitWorktreeInfo, WorktreeDependencyKind,
    create_agent_worktree_plan, discover_worktree_shared_dependency_clusters_with_home,
    execute_create_agent_worktree, prune_stale_agent_worktrees_plan,
    prune_stale_agent_worktrees_plan_for_infos,
};
use broomie_cleaners::dev::rust::{
    InstalledRustToolchain, cargo_sweep_uninstalled_items_for_target, parse_rustc_info_json,
    parse_rustup_toolchain_list, scan_cargo_sweep_uninstalled_toolchains,
};
use broomie_cleaners::dev::sdk_retention::{
    SdkFamily, SdkRetentionCleaner, compare_sdk_versions, scan_sdk_retention_report_with_nix_roots,
    sdk_retention_to_clean_items,
};
use broomie_cleaners::dev::toolchains::NixProfileRoots;
#[cfg(unix)]
use broomie_cleaners::dev::toolchains::scan_nix_generations_with_roots;
#[cfg(unix)]
use broomie_cleaners::system::linux::collect_nix_retention_candidates_with_roots;
use broomie_cleaners::{CleanerModule, CleanerRegistry, ScanContext};
use broomie_platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PackageManager, PlatformProfile,
    PrivilegeLevel, ProcessInfo, ProcessStatus, StandardPaths,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn write_bytes(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write test file");
}

fn make_proc(
    pid: u32,
    name: &str,
    cmd: Vec<&str>,
    exe: Option<&Path>,
    cwd: Option<&Path>,
) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: cmd.into_iter().map(str::to_string).collect(),
        exe: exe.map(Path::to_path_buf),
        cwd: cwd.map(Path::to_path_buf),
        status: ProcessStatus::Running,
        cpu_percent: 0.1,
        memory_bytes: 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 100,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    }
}

fn fake_linux_nix_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::NixOs),
        arch: "x86_64".to_string(),
        hostname: "nixos-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: vec![PackageManager::Nix],
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Broomie Test")
        .env("GIT_AUTHOR_EMAIL", "test@broomie.local")
        .env("GIT_COMMITTER_NAME", "Broomie Test")
        .env("GIT_COMMITTER_EMAIL", "test@broomie.local")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn sdk_version_sorting_uses_numeric_semver_ordering_never_lexicographical() {
    assert_eq!(compare_sdk_versions("100", "99"), Ordering::Greater);
    assert_eq!(compare_sdk_versions("100.0", "99.9"), Ordering::Greater);
    assert_eq!(compare_sdk_versions("10.0", "9.9"), Ordering::Greater);
    assert_eq!(compare_sdk_versions("8.10.2", "8.7"), Ordering::Greater);
    assert_eq!(
        compare_sdk_versions("gradle-100.0-bin", "gradle-99.5-bin"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("IntelliJIdea100.0", "IntelliJIdea99.9"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("iOS_100_0.dmg", "iOS_99_5.dmg"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("system-100-link", "system-99-link"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("2.0.0", "2.0.0-rc2"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("2.0.0-rc2", "2.0.0-rc1"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("2.0.0-rc1", "2.0.0-beta1"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("2.0.0-beta1", "2.0.0-alpha1"),
        Ordering::Greater
    );
}

#[tokio::test]
async fn keep_latest_n_sdks_protects_running_processes_and_respects_config_policy() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());
    let cancel = CancellationToken::new();

    // 1. Xcode Simulator runtime DMGs (9, 99, 100) + DeviceSupport (9.3, 16.0, 99.0, 100.0)
    write_bytes(
        &root.join("Library/Developer/CoreSimulator/Images/iOS_9_3.dmg"),
        b"sim9",
    );
    write_bytes(
        &root.join("Library/Developer/CoreSimulator/Images/iOS_99_0.dmg"),
        b"sim99",
    );
    write_bytes(
        &root.join("Library/Developer/CoreSimulator/Images/iOS_100_0.dmg"),
        b"sim100",
    );

    write_bytes(
        &root.join("Library/Developer/Xcode/iOS DeviceSupport/9.3/Symbols"),
        b"ds9",
    );
    write_bytes(
        &root.join("Library/Developer/Xcode/iOS DeviceSupport/16.0/Symbols"),
        b"ds16",
    );
    write_bytes(
        &root.join("Library/Developer/Xcode/iOS DeviceSupport/99.0/Symbols"),
        b"ds99",
    );
    write_bytes(
        &root.join("Library/Developer/Xcode/iOS DeviceSupport/100.0/Symbols"),
        b"ds100",
    );

    // 2. Android NDK installations (9.0.1, 24.0.1, 99.0.1, 100.0.1) + Gradle dists (7.6, 8.7, 99.0, 100.0)
    for ver in ["9.0.1", "24.0.1", "99.0.1", "100.0.1"] {
        write_bytes(
            &root.join(format!("Android/Sdk/ndk/{ver}/source.properties")),
            ver.as_bytes(),
        );
    }
    for ver in ["7.6", "8.7", "99.0", "100.0"] {
        write_bytes(
            &root.join(format!(
                ".gradle/wrapper/dists/gradle-{ver}-bin/hash/gradle.zip"
            )),
            ver.as_bytes(),
        );
    }

    // 3. JetBrains caches (IntelliJIdea: 9.1, 99.1, 100.0, 2025.1; PyCharm: 2023.1, 2024.1, 2025.1)
    for dir in [
        "IntelliJIdea9.1",
        "IntelliJIdea99.1",
        "IntelliJIdea100.0",
        "IntelliJIdea2025.1",
        "PyCharm2023.1",
        "PyCharm2024.1",
        "PyCharm2025.1",
    ] {
        write_bytes(
            &root.join(format!(".cache/JetBrains/{dir}/caches/idx")),
            b"jb",
        );
    }

    // Active running processes protect older versions 16.0 (Simulator), 24.0.1 (studio),
    // 7.6 (gradle), 99.1 (idea), and ALL PyCharm* (running pycharm with no version hint).
    let processes = vec![
        make_proc(
            101,
            "Simulator",
            vec!["Simulator", "--runtime", "16.0"],
            None,
            None,
        ),
        make_proc(102, "studio", vec!["studio", "--ndk", "24.0.1"], None, None),
        make_proc(
            103,
            "gradle",
            vec!["gradle", "--gradle-version", "7.6"],
            None,
            None,
        ),
        make_proc(
            104,
            "idea",
            vec!["/opt/JetBrains/IntelliJIdea99.1/bin/idea.sh"],
            None,
            None,
        ),
        make_proc(105, "pycharm", vec!["pycharm"], None, None),
    ];

    let nix_roots = NixProfileRoots::for_paths(&paths);
    let report =
        scan_sdk_retention_report_with_nix_roots(&paths, &nix_roots, 2, &processes, &cancel)
            .expect("sdk retention report");

    let prunable_paths: Vec<&Path> = report
        .entries
        .iter()
        .filter(|e| e.prunable)
        .map(|e| e.path.as_path())
        .collect();

    // Latest 2 (100 and 99 / 2025.1) are NEVER prunable
    assert!(
        !prunable_paths.contains(
            &root
                .join("Library/Developer/CoreSimulator/Images/iOS_100_0.dmg")
                .as_path()
        )
    );
    assert!(
        !prunable_paths.contains(
            &root
                .join("Library/Developer/CoreSimulator/Images/iOS_99_0.dmg")
                .as_path()
        )
    );
    assert!(
        prunable_paths.contains(
            &root
                .join("Library/Developer/CoreSimulator/Images/iOS_9_3.dmg")
                .as_path()
        )
    );

    // DeviceSupport: 100.0 & 99.0 kept, 16.0 protected by running Simulator, 9.3 prunable
    assert!(
        !prunable_paths.contains(
            &root
                .join("Library/Developer/Xcode/iOS DeviceSupport/100.0")
                .as_path()
        )
    );
    assert!(
        !prunable_paths.contains(
            &root
                .join("Library/Developer/Xcode/iOS DeviceSupport/99.0")
                .as_path()
        )
    );
    assert!(
        !prunable_paths.contains(
            &root
                .join("Library/Developer/Xcode/iOS DeviceSupport/16.0")
                .as_path()
        )
    );
    assert!(
        prunable_paths.contains(
            &root
                .join("Library/Developer/Xcode/iOS DeviceSupport/9.3")
                .as_path()
        )
    );

    // Android NDK: 100.0.1 & 99.0.1 kept, 24.0.1 protected by running studio, 9.0.1 prunable
    assert!(!prunable_paths.contains(&root.join("Android/Sdk/ndk/100.0.1").as_path()));
    assert!(!prunable_paths.contains(&root.join("Android/Sdk/ndk/99.0.1").as_path()));
    assert!(!prunable_paths.contains(&root.join("Android/Sdk/ndk/24.0.1").as_path()));
    assert!(prunable_paths.contains(&root.join("Android/Sdk/ndk/9.0.1").as_path()));

    // Gradle wrapper dists: 100.0 & 99.0 kept, 7.6 protected by running gradle, 8.7 prunable
    assert!(
        !prunable_paths.contains(
            &root
                .join(".gradle/wrapper/dists/gradle-100.0-bin")
                .as_path()
        )
    );
    assert!(
        !prunable_paths.contains(&root.join(".gradle/wrapper/dists/gradle-99.0-bin").as_path())
    );
    assert!(!prunable_paths.contains(&root.join(".gradle/wrapper/dists/gradle-7.6-bin").as_path()));
    assert!(prunable_paths.contains(&root.join(".gradle/wrapper/dists/gradle-8.7-bin").as_path()));

    // JetBrains: IntelliJIdea2025.1 & 100.0 kept, 99.1 protected by running idea, 9.1 prunable;
    // PyCharm2023.1 protected because generic `pycharm` process is running.
    assert!(!prunable_paths.contains(&root.join(".cache/JetBrains/IntelliJIdea2025.1").as_path()));
    assert!(!prunable_paths.contains(&root.join(".cache/JetBrains/IntelliJIdea100.0").as_path()));
    assert!(!prunable_paths.contains(&root.join(".cache/JetBrains/IntelliJIdea99.1").as_path()));
    assert!(prunable_paths.contains(&root.join(".cache/JetBrains/IntelliJIdea9.1").as_path()));
    assert!(!prunable_paths.contains(&root.join(".cache/JetBrains/PyCharm2023.1").as_path()));

    // Check CleanerRegistry & ScanContext config policy (`keep_latest_sdk_count = 1`)
    write_bytes(&paths.broomie_config_path(), b"keep_latest_sdk_count = 1\n");
    let profile = fake_linux_nix_profile();
    let inspector = MockProcessBackend::new(Vec::new(), 1);
    let ctx = ScanContext {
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
    assert_eq!(ctx.keep_latest_sdk_count(), 1);

    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    assert!(
        registry
            .modules()
            .iter()
            .any(|m| m.meta().id == SdkRetentionCleaner.meta().id)
    );
    let clean_items = SdkRetentionCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("sdk retention scan");
    // With keep_latest_sdk_count = 1 and no running processes, 99.0 is now also prunable while 100.0 is kept!
    assert!(
        clean_items
            .iter()
            .any(|i| i.path == root.join("Android/Sdk/ndk/99.0.1"))
    );
    assert!(
        !clean_items
            .iter()
            .any(|i| i.path == root.join("Android/Sdk/ndk/100.0.1"))
    );

    let direct_items = sdk_retention_to_clean_items(&report);
    assert!(
        direct_items
            .iter()
            .all(|i| i.cleaner_id == "dev.sdk_retention")
    );
    assert!(
        report
            .entries
            .iter()
            .any(|e| e.family == SdkFamily::JetBrainsCache && e.rank_newest_first == 0)
    );
}

#[cfg(unix)]
#[test]
fn nix_generations_protect_current_booted_and_active_user_profile_targets() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    let store_dir = root.join("nix/store");
    let sys_profiles_dir = root.join("nix/var/nix/profiles");
    let user_profiles_dir = root.join(".local/state/nix/profiles");
    fs::create_dir_all(&store_dir).expect("mkdir store");
    fs::create_dir_all(&sys_profiles_dir).expect("mkdir sys profiles");
    fs::create_dir_all(&user_profiles_dir).expect("mkdir user profiles");
    fs::create_dir_all(root.join("run")).expect("mkdir run");

    for gen_num in [9u64, 10, 98, 99, 100] {
        let store_target = store_dir.join(format!("gen-{gen_num}-nixos-system"));
        fs::create_dir_all(&store_target).expect("mkdir store target");
        let link_path = sys_profiles_dir.join(format!("system-{gen_num}-link"));
        symlink(&store_target, &link_path).expect("symlink system gen");
    }

    // Booted kernel is still on old gen 9; current-system was switched to gen 98 before 99/100 were built!
    symlink(
        store_dir.join("gen-9-nixos-system"),
        root.join("run/booted-system"),
    )
    .expect("booted-system symlink");
    symlink(
        sys_profiles_dir.join("system-98-link"),
        root.join("run/current-system"),
    )
    .expect("current-system symlink");

    // User home-manager generations: 1, 2, 99, 100 with ~/.nix-profile pointing to 1!
    for gen_num in [1u64, 2, 99, 100] {
        let hm_store = store_dir.join(format!("hm-{gen_num}"));
        fs::create_dir_all(&hm_store).expect("mkdir hm store");
        symlink(
            &hm_store,
            user_profiles_dir.join(format!("home-manager-{gen_num}-link")),
        )
        .expect("symlink hm gen");
    }
    symlink(
        user_profiles_dir.join("home-manager-1-link"),
        root.join(".nix-profile"),
    )
    .expect("nix-profile symlink");

    let nix_roots = NixProfileRoots::for_paths(&paths);
    let gens = scan_nix_generations_with_roots(&nix_roots, 2);

    let find_gen = |prof: &str, num: u64| {
        gens.iter()
            .find(|g| g.profile_name == prof && g.generation == num)
            .unwrap_or_else(|| panic!("missing {prof}-{num}-link"))
    };

    // Numeric order: 100 is rank 0, 99 is rank 1 (both kept!)
    assert_eq!(find_gen("system", 100).rank_newest_first, 0);
    assert!(find_gen("system", 100).is_latest_n_kept);
    assert!(!find_gen("system", 100).prunable);

    assert_eq!(find_gen("system", 99).rank_newest_first, 1);
    assert!(find_gen("system", 99).is_latest_n_kept);
    assert!(!find_gen("system", 99).prunable);

    // Gen 98 is /run/current-system -> strictly protected!
    assert!(find_gen("system", 98).is_current_system);
    assert!(!find_gen("system", 98).prunable);

    // Gen 9 is /run/booted-system -> strictly protected!
    assert!(find_gen("system", 9).is_booted_system);
    assert!(!find_gen("system", 9).prunable);

    // Only Gen 10 is prunable!
    assert!(find_gen("system", 10).prunable);

    // User profile: gen 1 is active ~/.nix-profile target -> protected; gen 2 -> prunable!
    assert!(find_gen("home-manager", 1).is_active_user_profile);
    assert!(!find_gen("home-manager", 1).prunable);
    assert!(find_gen("home-manager", 2).prunable);
    assert!(!find_gen("home-manager", 99).prunable);
    assert!(!find_gen("home-manager", 100).prunable);

    // Linux nh-clean / nix-env retention candidates only delete unprotected generations 10 and 2!
    let profile = fake_linux_nix_profile();
    let linux_cands = collect_nix_retention_candidates_with_roots(&profile, &nix_roots, 2);
    assert_eq!(linux_cands.len(), 2);
    for cand in &linux_cands {
        if let CleanMethod::CliCommand { program, args } = &cand.method {
            assert_eq!(program, "nix-env");
            assert!(args.contains(&"--delete-generations".to_string()));
            if cand.path.ends_with("system") {
                assert!(args.contains(&"10".to_string()));
                for protected in ["9", "98", "99", "100"] {
                    assert!(!args.contains(&protected.to_string()));
                }
            } else {
                assert!(args.contains(&"2".to_string()));
                for protected in ["1", "99", "100"] {
                    assert!(!args.contains(&protected.to_string()));
                }
            }
        } else {
            panic!("expected CliCommand for nix generation prune");
        }
    }
}

#[test]
fn cargo_sweep_installed_toolchains_flags_uninstalled_and_respects_cargo_lock() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let cancel = CancellationToken::new();

    let rustup_out = "\
stable-x86_64-unknown-linux-gnu (active) /home/dev/.rustup/toolchains/stable-x86_64-unknown-linux-gnu
1.100.0-x86_64-unknown-linux-gnu (default)
";
    let parsed_tc = parse_rustup_toolchain_list(rustup_out, Some(Path::new("/home/dev/.rustup")));
    assert_eq!(parsed_tc.len(), 2);
    assert!(parsed_tc[0].is_active);
    assert_eq!(
        parsed_tc[0].sysroot.as_deref(),
        Some(Path::new(
            "/home/dev/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"
        ))
    );
    assert!(parsed_tc[1].is_default);
    assert_eq!(
        parsed_tc[1].sysroot.as_deref(),
        Some(Path::new(
            "/home/dev/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu"
        ))
    );

    let rustc_info_raw = r#"{
        "rustc_fingerprint": 18396091163264189839,
        "outputs": {
            "1": {"success": true, "stdout": "rustc 1.100.1\ncommit-hash: deadbeef\nrelease: 1.100.1\nhost: x86_64-unknown-linux-gnu\n"},
            "2": {"success": true, "stdout": "___\nlib___.rlib\n/home/dev/.rustup/toolchains/stable-x86_64-unknown-linux-gnu\noff\n"}
        }
    }"#;
    let info = parse_rustc_info_json(rustc_info_raw).expect("parse rustc_info");
    assert_eq!(info.rustc_fingerprint, Some(18396091163264189839));
    assert_eq!(
        info.sysroot.as_deref(),
        Some(Path::new(
            "/home/dev/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"
        ))
    );
    assert_eq!(info.commit_hash.as_deref(), Some("deadbeef"));

    // Build synthetic project with mixed installed (fp=111) and uninstalled (fp=999) artifacts
    let proj = root.join("proj-rust");
    write_bytes(&proj.join("Cargo.toml"), b"[package]\nname = \"demo\"\n");
    write_bytes(
        &proj.join("target/.rustc_info.json"),
        rustc_info_raw.as_bytes(),
    );
    write_bytes(
        &proj.join("target/debug/.fingerprint/serde-aaa111/serde.json"),
        br#"{"rustc":111,"features":"[]"}"#,
    );
    write_bytes(
        &proj.join("target/debug/deps/libserde-aaa111.rlib"),
        b"installed-rlib",
    );
    write_bytes(
        &proj.join("target/debug/.fingerprint/serde-bbb999/serde.json"),
        br#"{"rustc":999,"features":"[]"}"#,
    );
    write_bytes(
        &proj.join("target/debug/deps/libserde-bbb999.rlib"),
        b"uninstalled-toolchain-rlib",
    );

    let installed = vec![InstalledRustToolchain {
        name: "stable-x86_64-unknown-linux-gnu".to_string(),
        sysroot: Some(PathBuf::from(
            "/home/dev/.rustup/toolchains/stable-x86_64-unknown-linux-gnu",
        )),
        is_default: true,
        is_active: true,
        rustc_version: Some("1.100.1".to_string()),
        commit_hash: Some("deadbeef".to_string()),
        known_fingerprints: vec![111],
    }];

    // Empty installed list fails safe
    assert!(
        scan_cargo_sweep_uninstalled_toolchains(&proj, &[], &cancel)
            .expect("empty safe")
            .is_none()
    );

    let cand = scan_cargo_sweep_uninstalled_toolchains(&proj, &installed, &cancel)
        .expect("scan")
        .expect("should detect uninstalled artifacts");
    assert_eq!(cand.uninstalled_fingerprints, vec![999]);
    assert!(
        cand.stale_paths
            .contains(&proj.join("target/debug/.fingerprint/serde-bbb999"))
    );
    assert!(
        cand.stale_paths
            .contains(&proj.join("target/debug/deps/libserde-bbb999.rlib"))
    );
    assert!(
        !cand
            .stale_paths
            .contains(&proj.join("target/debug/.fingerprint/serde-aaa111"))
    );
    assert!(
        !cand
            .stale_paths
            .contains(&proj.join("target/debug/deps/libserde-aaa111.rlib"))
    );

    let items =
        cargo_sweep_uninstalled_items_for_target(&proj, &installed, &cancel).expect("items");
    assert!(!items.is_empty());
    assert!(
        items
            .iter()
            .all(|i| i.cleaner_id == "dev.rust.sweep_toolchains")
    );

    // Active `.cargo-lock` must skip the target!
    let lock_path = proj.join("target/.cargo-lock");
    let lock_file = File::create(&lock_path).expect("create lock");
    lock_file.lock().expect("flock exclusive");
    assert!(
        scan_cargo_sweep_uninstalled_toolchains(&proj, &installed, &cancel)
            .expect("locked scan")
            .is_none(),
        "actively locked target/.cargo-lock must prevent toolchain sweep"
    );
    drop(lock_file);
}

#[test]
fn worktree_shared_dependency_clusters_and_worktrunk_create_prune_plans() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let cancel = CancellationToken::new();

    // 1. Initialize real Git repo with 1 commit on `main` (ignoring dependency dirs)
    let repo = root.join("my-repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    run_git(&repo, &["init", "-b", "main"]);
    write_bytes(&repo.join("README.md"), b"# Demo\n");
    write_bytes(
        &repo.join(".gitignore"),
        b"node_modules/\n.venv/\ntarget/\n",
    );
    run_git(&repo, &["add", "README.md", ".gitignore"]);
    run_git(&repo, &["commit", "-m", "initial"]);

    // 2. Test create_agent_worktree_plan validation + execution (`worktrunk`-style)
    let bad_req = AgentWorktreeCreateRequest {
        repo_root: repo.clone(),
        branch: "-bad..branch".to_string(),
        target_path: None,
        base_ref: None,
        create_branch: true,
        cow_seed_dependencies: false,
    };
    assert!(
        create_agent_worktree_plan(&bad_req)
            .blocked_reason
            .is_some()
    );

    let wt_clean_path = repo.join(".worktrees/agent-clean");
    let create_req_1 = AgentWorktreeCreateRequest {
        repo_root: repo.clone(),
        branch: "feat/agent-clean".to_string(),
        target_path: Some(wt_clean_path.clone()),
        base_ref: Some("main".to_string()),
        create_branch: true,
        cow_seed_dependencies: false,
    };
    let plan1 = create_agent_worktree_plan(&create_req_1);
    assert!(plan1.blocked_reason.is_none());
    let outcome1 = execute_create_agent_worktree(&plan1).expect("execute worktree 1");
    assert!(
        outcome1.succeeded,
        "worktree 1 failed: {:?}",
        outcome1.error
    );
    assert_eq!(
        outcome1.created_path.as_deref(),
        Some(wt_clean_path.as_path())
    );

    let wt_busy_path = repo.join(".worktrees/agent-busy");
    let plan2 = create_agent_worktree_plan(&AgentWorktreeCreateRequest {
        repo_root: repo.clone(),
        branch: "feat/agent-busy".to_string(),
        target_path: Some(wt_busy_path.clone()),
        base_ref: Some("main".to_string()),
        create_branch: true,
        cow_seed_dependencies: false,
    });
    let outcome2 = execute_create_agent_worktree(&plan2).expect("execute worktree 2");
    assert!(outcome2.succeeded);

    // 3. Populate shared dependency dirs across primary + 2 linked worktrees
    for wt in [&repo, &wt_clean_path, &wt_busy_path] {
        write_bytes(
            &wt.join("node_modules/pkg/index.js"),
            b"module.exports = 1;",
        );
        write_bytes(&wt.join(".venv/lib/site.py"), b"# py");
        write_bytes(&wt.join("target/debug/libfoo.rlib"), b"rlib");
    }

    // Lock `wt_busy_path/target/.cargo-lock` and add a running process referencing `wt_busy_path`
    let busy_lock = File::create(wt_busy_path.join("target/.cargo-lock")).expect("cargo lock");
    busy_lock.lock().expect("flock cargo lock");

    let wt_clean_admin = repo.join(".git/worktrees/agent-clean");
    write_bytes(&wt_clean_admin.join("index.lock"), b"lock");

    let processes = vec![make_proc(
        7777,
        "claude",
        vec!["claude", "--worktree"],
        None,
        Some(&wt_busy_path),
    )];

    let clusters = discover_worktree_shared_dependency_clusters_with_home(
        std::slice::from_ref(&repo),
        Some(root),
        &processes,
        &cancel,
    );
    assert_eq!(clusters.len(), 3);
    for kind in [
        WorktreeDependencyKind::NodeModules,
        WorktreeDependencyKind::Venv,
        WorktreeDependencyKind::CargoTarget,
    ] {
        let cluster = clusters
            .iter()
            .find(|c| c.kind == kind)
            .unwrap_or_else(|| panic!("missing cluster for {kind:?}"));
        assert_eq!(cluster.members.len(), 3);
        assert!(cluster.has_blocked_members);

        let same_wt = |a: &Path, b: &Path| -> bool {
            a == b
                || match (fs::canonicalize(a), fs::canonicalize(b)) {
                    (Ok(ca), Ok(cb)) => ca == cb,
                    _ => false,
                }
        };
        let busy_member = cluster
            .members
            .iter()
            .find(|m| same_wt(&m.worktree_path, &wt_busy_path))
            .expect("busy member");
        assert!(!busy_member.is_safe_to_dedupe);
        assert_eq!(busy_member.active_pids, vec![7777]);
        assert!(busy_member.has_cargo_lock);

        let clean_member = cluster
            .members
            .iter()
            .find(|m| same_wt(&m.worktree_path, &wt_clean_path))
            .expect("clean member");
        assert!(!clean_member.is_safe_to_dedupe);
        assert!(clean_member.has_git_index_lock);

        let primary_member = cluster
            .members
            .iter()
            .find(|m| m.is_primary)
            .expect("primary member");
        assert!(primary_member.is_safe_to_dedupe);
    }

    // Remove index.lock and check prune_stale_agent_worktrees_plan protections
    fs::remove_file(wt_clean_admin.join("index.lock")).expect("remove index.lock");
    // Make `wt_busy_path` dirty & unmerged too, while `wt_clean_path` stays clean & merged
    write_bytes(&wt_busy_path.join("untracked.txt"), b"dirty");
    run_git(&wt_busy_path, &["add", "untracked.txt"]);
    run_git(&wt_busy_path, &["commit", "-m", "unmerged work"]);
    write_bytes(&wt_busy_path.join("dirty.txt"), b"uncommitted");

    let prune_plan = prune_stale_agent_worktrees_plan(&repo, &processes, &cancel);
    assert_eq!(prune_plan.prunable_count, 1);
    assert_eq!(prune_plan.protected_count, 1);

    let same_wt = |a: &Path, b: &Path| -> bool {
        a == b
            || match (fs::canonicalize(a), fs::canonicalize(b)) {
                (Ok(ca), Ok(cb)) => ca == cb,
                _ => false,
            }
    };
    let clean_decision = prune_plan
        .candidates
        .iter()
        .find(|d| same_wt(&d.worktree.worktree_path, &wt_clean_path))
        .expect("clean decision");
    assert!(clean_decision.prune_eligible);
    assert!(clean_decision.protection_reasons.is_empty());

    let busy_decision = prune_plan
        .candidates
        .iter()
        .find(|d| same_wt(&d.worktree.worktree_path, &wt_busy_path))
        .expect("busy decision");
    assert!(!busy_decision.prune_eligible);
    assert!(
        busy_decision
            .protection_reasons
            .iter()
            .any(|r| r.contains("dirty"))
    );
    assert!(
        busy_decision
            .protection_reasons
            .iter()
            .any(|r| r.contains("unmerged"))
    );
    assert!(
        busy_decision
            .protection_reasons
            .iter()
            .any(|r| r.contains(".cargo-lock"))
    );
    assert!(
        busy_decision
            .protection_reasons
            .iter()
            .any(|r| r.contains("7777"))
    );

    // Also verify `ahead_count > 0` and primary protection via `prune_stale_agent_worktrees_plan_for_infos`
    let synthetic_infos = vec![
        GitWorktreeInfo {
            repo_root: repo.clone(),
            worktree_name: "main".to_string(),
            worktree_path: repo.clone(),
            is_primary: true,
            ..Default::default()
        },
        GitWorktreeInfo {
            repo_root: repo.clone(),
            worktree_name: "ahead".to_string(),
            worktree_path: root.join("wt-ahead"),
            ahead_count: 2,
            ..Default::default()
        },
    ];
    let synth_plan = prune_stale_agent_worktrees_plan_for_infos(&repo, &synthetic_infos, &[]);
    assert_eq!(synth_plan.prunable_count, 0);
    assert_eq!(synth_plan.protected_count, 2);

    drop(busy_lock);
}
