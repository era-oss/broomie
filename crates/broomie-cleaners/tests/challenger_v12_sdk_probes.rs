#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cmp::Ordering;
use std::fs;
use std::path::Path;

use broomie_cleaners::dev::sdk_retention::{
    SdkFamily, compare_sdk_versions, evaluate_sdk_process_protection,
    scan_sdk_retention_report_with_nix_roots,
};
use broomie_cleaners::dev::toolchains::NixProfileRoots;
#[cfg(unix)]
use broomie_cleaners::dev::toolchains::scan_nix_generations_with_roots;
use broomie_platform::{ProcessInfo, ProcessStatus, StandardPaths};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn write_bytes(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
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
        cpu_percent: 0.5,
        memory_bytes: 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 100,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    }
}

#[test]
fn challenger_sdk_numeric_vs_lexicographic_sorting_boundaries() {
    assert_eq!(compare_sdk_versions("100.0.0", "99.0.0"), Ordering::Greater);
    assert_eq!(compare_sdk_versions("18.0", "9.0"), Ordering::Greater);
    assert_eq!(compare_sdk_versions("18.10.2", "18.2.9"), Ordering::Greater);
    assert_eq!(
        compare_sdk_versions("26.1.10909125", "25.2.9519653"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("2.0.0", "2.0.0-rc10"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("2.0.0-rc10", "2.0.0-rc2"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("2.0.0-rc1", "2.0.0-beta9"),
        Ordering::Greater
    );
    assert_eq!(
        compare_sdk_versions("2.0.0-beta2", "2.0.0-alpha9"),
        Ordering::Greater
    );
}

#[cfg(unix)]
#[test]
fn challenger_nix_direct_store_targets_and_keep_zero_safety() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    let store = root.join("nix/store");
    let sys_profiles = root.join("nix/var/nix/profiles");
    fs::create_dir_all(&store).unwrap();
    fs::create_dir_all(&sys_profiles).unwrap();
    fs::create_dir_all(root.join("run")).unwrap();

    for gen_num in [9u64, 18, 99, 100] {
        let target = store.join(format!("hash{gen_num}-nixos-system"));
        fs::create_dir_all(&target).unwrap();
        symlink(&target, sys_profiles.join(format!("system-{gen_num}-link"))).unwrap();
    }

    // Real NixOS style: `/run/current-system` and `/run/booted-system` point directly to `/nix/store/...`
    // (NOT via `system-N-link`).
    symlink(
        store.join("hash9-nixos-system"),
        root.join("run/booted-system"),
    )
    .unwrap();
    symlink(
        store.join("hash18-nixos-system"),
        root.join("run/current-system"),
    )
    .unwrap();

    let roots = NixProfileRoots::for_paths(&paths);
    // Even with keep_latest_n = 0, current-system (18) and booted-system (9) MUST remain protected!
    let gens_zero = scan_nix_generations_with_roots(&roots, 0);
    let get_gen = |n: u64| gens_zero.iter().find(|g| g.generation == n).unwrap();

    assert!(get_gen(9).is_booted_system);
    assert!(!get_gen(9).prunable);
    assert!(get_gen(18).is_current_system);
    assert!(!get_gen(18).prunable);
    assert!(get_gen(99).prunable);
    assert!(get_gen(100).prunable);

    // With keep_latest_n = 2: 100 & 99 kept, 18 & 9 protected -> 0 prunable!
    let gens_two = scan_nix_generations_with_roots(&roots, 2);
    assert!(gens_two.iter().all(|g| !g.prunable));
}

#[test]
fn challenger_sdk_process_lock_guard_with_keep_zero_and_path_references() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());
    let cancel = CancellationToken::new();

    for ver in ["9.0", "18.0", "99.0.0", "100.0.0"] {
        write_bytes(
            &root.join(format!("Android/Sdk/ndk/{ver}/source.properties")),
            ver.as_bytes(),
        );
    }

    // Active process referencing NDK 9.0 by path in cmdline (e.g. clang inside ndk/9.0)
    let ndk9_path = root.join("Android/Sdk/ndk/9.0");
    let clang_exe = ndk9_path.join("toolchains/llvm/bin/clang");
    let procs = vec![make_proc(
        9001,
        "clang",
        vec![clang_exe.to_str().unwrap()],
        Some(&clang_exe),
        None,
    )];

    let (pids, protected, _) = evaluate_sdk_process_protection(
        &procs,
        SdkFamily::AndroidNdk,
        "AndroidNdk",
        "9.0",
        &ndk9_path,
    );
    assert!(protected);
    assert_eq!(pids, vec![9001]);

    // Even with keep_latest_n = 0, the process-referenced NDK 9.0 MUST NOT be prunable!
    let nix_roots = NixProfileRoots::for_paths(&paths);
    let report =
        scan_sdk_retention_report_with_nix_roots(&paths, &nix_roots, 0, &procs, &cancel).unwrap();
    let ndk9 = report
        .entries
        .iter()
        .find(|e| e.family == SdkFamily::AndroidNdk && e.version == "9.0")
        .unwrap();
    assert!(ndk9.is_protected_by_process);
    assert!(!ndk9.prunable);
}
