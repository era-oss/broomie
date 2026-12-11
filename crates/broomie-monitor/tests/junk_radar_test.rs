use std::path::PathBuf;
use std::sync::Mutex;

use broomie_monitor::{
    IoTracker, JunkReport, MonitorError, SnapshotOptions, TimerCommandRunner, build_junk_report,
    capture_hot_dir_snapshots, capture_hot_dir_snapshots_with_options, collect_watch_candidates,
    install_radar_timer, radar_timer_status, uninstall_radar_timer,
};
use broomie_platform::{
    LinuxDistro, OsKind, PlatformProfile, ProcessInfo, ProcessStatus, StandardPaths,
};
use broomie_storage::{DirSnapshot, StorageDb};
use chrono::{Duration, Utc};
use tempfile::TempDir;

#[derive(Default)]
struct MockTimerRunner {
    commands: Mutex<Vec<(String, Vec<String>)>>,
}

impl MockTimerRunner {
    fn recorded(&self) -> Vec<(String, Vec<String>)> {
        self.commands.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl TimerCommandRunner for MockTimerRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
        let mut guard = self
            .commands
            .lock()
            .map_err(|_| MonitorError::TimerCommand("mock mutex poisoned".to_string()))?;
        guard.push((
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ));
        Ok(String::new())
    }
}

fn make_io_proc(pid: u32, name: &str, written_bytes: u64) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: None,
        cwd: None,
        status: ProcessStatus::Sleeping,
        cpu_percent: 0.0,
        memory_bytes: 1024,
        written_bytes,
        start_time_secs: 100,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    }
}

#[test]
fn io_tracker_computes_deltas_and_evicts_dead_pids() {
    let mut tracker = IoTracker::new();

    // Tick 1 establishes baseline
    let first = tracker.tick(&[
        make_io_proc(10, "cargo", 1_000),
        make_io_proc(20, "chrome", 5_000),
    ]);
    assert!(first.is_empty());

    // Tick 2 emits positive deltas grouped by app_group
    let second = tracker.tick(&[
        make_io_proc(10, "cargo", 11_000),
        make_io_proc(20, "chrome", 5_000),
    ]);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].pid, 10);
    assert_eq!(second[0].app_group, "rust");
    assert_eq!(second[0].bytes_written_delta, 10_000);
    assert!(second[0].rate_bytes_per_sec > 0.0);

    // Tick 3 removes pid 20, re-adds pid 20 later as fresh baseline (no negative/stale spike)
    let third = tracker.tick(&[make_io_proc(10, "cargo", 11_000)]);
    assert!(third.is_empty());
    let fourth = tracker.tick(&[
        make_io_proc(10, "cargo", 11_000),
        make_io_proc(20, "chrome", 8_000),
    ]);
    assert!(fourth.is_empty());
}

#[test]
fn hot_dir_snapshotter_and_junk_report_formats() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let cache_dir = paths.home.join(".cache");
    std::fs::create_dir_all(&cache_dir).expect("create cache dir");
    std::fs::write(cache_dir.join("blob.bin"), vec![1_u8; 2048]).expect("write cache blob");

    let profile = PlatformProfile::detect();
    let snaps = capture_hot_dir_snapshots(&paths, &profile);
    assert!(
        snaps
            .iter()
            .any(|s| s.dir_path == cache_dir.to_string_lossy() && s.size_bytes >= 2048),
        "expected snapshot for ~/.cache, got {snaps:?}"
    );

    let db = StorageDb::open_in_memory().expect("in-memory db");
    let now = Utc::now();
    db.record_dir_snapshots(
        "s1",
        now - Duration::hours(12),
        &[DirSnapshot {
            dir_path: cache_dir.to_string_lossy().into_owned(),
            category: "Cache".to_string(),
            size_bytes: 1024,
            file_count: 1,
        }],
    )
    .expect("snap 1");
    db.record_dir_snapshots(
        "s2",
        now,
        &[DirSnapshot {
            dir_path: cache_dir.to_string_lossy().into_owned(),
            category: "Cache".to_string(),
            size_bytes: 5120,
            file_count: 2,
        }],
    )
    .expect("snap 2");

    let mut tracker = IoTracker::new();
    let _ = tracker.tick(&[make_io_proc(42, "cargo", 1_000)]);
    let samples = tracker.tick(&[make_io_proc(42, "cargo", 9_192)]);
    db.record_process_write_samples(&samples)
        .expect("record write samples");

    let report = build_junk_report(&db, now - Duration::hours(24), 5).expect("build report");
    assert_eq!(report.total_growth_bytes, 4096);
    assert_eq!(report.top_writers.len(), 1);
    assert_eq!(report.top_writers[0].app_group, "rust");

    let table = report.to_table();
    assert!(table.contains("Junk Radar Report"));
    assert!(table.contains("rust"));
    assert!(table.contains("+4.0 KiB"));

    let md = report.to_markdown();
    assert!(md.contains("# Junk Radar Report"));
    assert!(md.contains("| App Group | Process |"));

    let json = report.to_json().expect("report json");
    let parsed: JunkReport = serde_json::from_str(&json).expect("parse report json");
    assert_eq!(parsed.total_growth_bytes, 4096);
}

#[test]
fn radar_timer_install_status_and_uninstall_across_platforms() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let exe = PathBuf::from("/usr/local/bin/broomie");
    let mut profile = PlatformProfile::detect();

    // Linux systemd --user
    profile.os = OsKind::Linux(LinuxDistro::Arch);
    let linux_runner = MockTimerRunner::default();
    let st = install_radar_timer(30, &profile, &paths, &exe, &linux_runner)
        .expect("install linux timer");
    assert!(st.installed);
    assert_eq!(st.backend, "systemd-user");
    assert_eq!(st.interval_minutes, Some(30));
    let timer_path = st.unit_path.clone().expect("systemd timer path");
    assert!(timer_path.is_file());
    let timer_text = std::fs::read_to_string(&timer_path).expect("read timer");
    assert!(timer_text.contains("OnUnitActiveSec=30m"));
    assert!(radar_timer_status(&profile, &paths).installed);
    assert_eq!(linux_runner.recorded().len(), 2);

    let un = uninstall_radar_timer(&profile, &paths, &linux_runner).expect("uninstall linux timer");
    assert!(!un.installed);
    assert!(!timer_path.exists());

    // macOS launchd
    profile.os = OsKind::MacOs {
        version: "15.2".to_string(),
    };
    let mac_runner = MockTimerRunner::default();
    let mac_st = install_radar_timer(15, &profile, &paths, &exe, &mac_runner)
        .expect("install launchd timer");
    assert!(mac_st.installed);
    assert_eq!(mac_st.backend, "launchd");
    let plist_path = mac_st.unit_path.clone().expect("plist path");
    assert!(plist_path.is_file());
    let plist_text = std::fs::read_to_string(&plist_path).expect("read plist");
    assert!(plist_text.contains("<integer>900</integer>"));
    assert!(radar_timer_status(&profile, &paths).installed);
    let mac_un = uninstall_radar_timer(&profile, &paths, &mac_runner).expect("uninstall mac");
    assert!(!mac_un.installed);
    assert!(!plist_path.exists());

    // Windows Task Scheduler
    profile.os = OsKind::Windows {
        build: "26100".to_string(),
    };
    let win_runner = MockTimerRunner::default();
    let win_st =
        install_radar_timer(45, &profile, &paths, &exe, &win_runner).expect("install windows task");
    assert!(win_st.installed);
    assert_eq!(win_st.backend, "windows-task-scheduler");
    assert_eq!(win_runner.recorded()[0].0, "schtasks");
    let win_un = uninstall_radar_timer(&profile, &paths, &win_runner).expect("uninstall win");
    assert!(!win_un.installed);
    assert_eq!(win_runner.recorded()[1].0, "schtasks");
}

#[test]
fn io_tracker_ignores_pid_reuse_with_higher_written_bytes() {
    let mut tracker = IoTracker::new();
    let mut old_proc = make_io_proc(55, "cargo", 1_000);
    old_proc.start_time_secs = 1_000;
    assert!(tracker.tick(&[old_proc]).is_empty());

    let mut reused_proc = make_io_proc(55, "node", 9_000);
    reused_proc.start_time_secs = 2_000;
    let samples = tracker.tick(&[reused_proc]);
    assert!(
        samples.is_empty(),
        "PID reuse with changed start_time_secs must reset baseline without bogus delta"
    );

    let mut reused_proc_2 = make_io_proc(55, "node", 12_000);
    reused_proc_2.start_time_secs = 2_000;
    let samples2 = tracker.tick(&[reused_proc_2]);
    assert_eq!(samples2.len(), 1);
    assert_eq!(samples2[0].bytes_written_delta, 3_000);
}

#[test]
fn hot_dir_snapshotter_avoids_double_counting_nested_cache_dirs() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let cache_root = paths.home.join(".cache");
    let pip_cache = cache_root.join("pip");
    std::fs::create_dir_all(&pip_cache).unwrap();
    let top_path = cache_root.join("top.bin");
    let wheel_path = pip_cache.join("wheel.whl");
    std::fs::write(&top_path, vec![1u8; 1000]).unwrap();
    std::fs::write(&wheel_path, vec![2u8; 4000]).unwrap();

    let profile = PlatformProfile::detect();
    let snaps = capture_hot_dir_snapshots(&paths, &profile);

    let root_snap = snaps
        .iter()
        .find(|s| s.dir_path == cache_root.to_string_lossy())
        .expect("root cache snap");
    let pip_snap = snaps
        .iter()
        .find(|s| s.dir_path == pip_cache.to_string_lossy())
        .expect("pip cache snap");

    assert_allocation_matches(pip_snap.size_bytes, &wheel_path);
    assert_eq!(pip_snap.file_count, 1);
    assert_allocation_matches(root_snap.size_bytes, &top_path);
    assert_eq!(root_snap.file_count, 1);
}

fn expected_physical_file_bytes(path: &std::path::Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        panic!("symlink_metadata failed for {}", path.display());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    // Windows: the snapshotter reports the file's real AllocationSize, which is only knowable
    // through the same Win32 query the production code uses. Expose the logical length here and
    // let the assertions compare bounds instead of an exact allocation.
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

/// Assert a snapshot's byte total against the file's allocation where the platform exposes it.
///
/// POSIX reports `st_blocks` so the totals match exactly; Windows reports `AllocationSize`, which
/// a temp-dir volume may round by a cluster size this test cannot query, so only the lower bound
/// (the logical length) is asserted there.
fn assert_allocation_matches(actual: u64, path: &std::path::Path) {
    #[cfg(unix)]
    assert_eq!(actual, expected_physical_file_bytes(path));
    #[cfg(not(unix))]
    {
        let Ok(meta) = std::fs::metadata(path) else {
            panic!("metadata failed for {}", path.display());
        };
        let len = meta.len();
        assert!(
            actual >= len,
            "{}: allocated {actual} must cover the logical length {len}",
            path.display()
        );
    }
}

#[test]
fn radar_timer_escapes_systemd_and_rejects_invalid_paths() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let mut profile = PlatformProfile::detect();
    profile.os = OsKind::Linux(LinuxDistro::Arch);

    let runner = MockTimerRunner::default();
    let pct_exe = PathBuf::from("/opt/100%dev/broomie");
    let st = install_radar_timer(10, &profile, &paths, &pct_exe, &runner).unwrap();
    let svc = std::fs::read_to_string(
        st.unit_path
            .unwrap()
            .with_file_name("broomie-radar.service"),
    )
    .unwrap();
    assert!(svc.contains("100%%dev"));

    let bad_exe = PathBuf::from("/opt/bad\nExecStartPre=/bin/sh/broomie");
    assert!(install_radar_timer(10, &profile, &paths, &bad_exe, &runner).is_err());

    profile.os = OsKind::Windows {
        build: "26100".to_string(),
    };
    let win_st = install_radar_timer(5000, &profile, &paths, &pct_exe, &runner).unwrap();
    assert_eq!(win_st.interval_minutes, Some(1439));
}

#[test]
fn snapshotter_omits_capped_dirs_and_respects_exclusions_without_symlinks() {
    use broomie_monitor::junk_radar::snapshotter::capture_hot_dir_snapshots_with_entry_limit;

    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let cache_root = paths.home.join(".cache");
    let pip_cache = cache_root.join("pip");
    let sub_cache = cache_root.join("sub");
    std::fs::create_dir_all(&pip_cache).unwrap();
    std::fs::create_dir_all(&sub_cache).unwrap();

    let mut expected_sub_bytes = 0_u64;
    for i in 0..20 {
        let p = sub_cache.join(format!("file_{i:02}.bin"));
        std::fs::write(&p, vec![1u8; 256]).unwrap();
        expected_sub_bytes = expected_sub_bytes.saturating_add(expected_physical_file_bytes(&p));
    }
    let wheel_path = pip_cache.join("wheel.whl");
    std::fs::write(&wheel_path, vec![2u8; 4096]).unwrap();

    // Symlink inside ~/.cache pointing outside must never be followed.
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("giant.bin"), vec![9u8; 65_536]).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, cache_root.join("sym_outside")).unwrap();

    let profile = PlatformProfile::detect();

    // With explicit entry cap 10, `cache_root` (>20 entries) hits the cap and must be omitted cleanly,
    // while `pip_cache` (1 entry) is still recorded.
    let capped_snaps = capture_hot_dir_snapshots_with_entry_limit(&paths, &profile, 10);
    assert!(
        !capped_snaps
            .iter()
            .any(|s| s.dir_path == cache_root.to_string_lossy()),
        "capped directory snapshot must be omitted to avoid bogus growth deltas: {capped_snaps:?}"
    );
    let pip_snap = capped_snaps
        .iter()
        .find(|s| s.dir_path == pip_cache.to_string_lossy())
        .expect("pip snap within cap");
    assert_allocation_matches(pip_snap.size_bytes, &wheel_path);

    // With entry cap 100, `cache_root` succeeds with exact physical byte total,
    // excluding `pip_cache` (via canonical root + relative join) and `sym_outside`.
    let full_snaps = capture_hot_dir_snapshots_with_entry_limit(&paths, &profile, 100);
    let root_snap = full_snaps
        .iter()
        .find(|s| s.dir_path == cache_root.to_string_lossy())
        .expect("uncapped cache root snap");
    // Physical allocation is filesystem-defined (NTFS clusters, ReFS block cloning); the aggregate
    // must at least cover the logical bytes of the 20 files and stay below the per-file rounding
    // bound on POSIX, where the exact sum is known.
    #[cfg(unix)]
    assert_eq!(root_snap.size_bytes, expected_sub_bytes);
    #[cfg(not(unix))]
    assert!(root_snap.size_bytes >= 20 * 256);
    assert_eq!(root_snap.file_count, 20);
}

#[test]
fn capture_hot_dir_snapshots_streams_over_50k_entries_and_deep_nesting() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let registry_dir = paths.home.join(".cargo").join("registry");
    let src_dir = registry_dir.join("src");
    std::fs::create_dir_all(&src_dir).expect("create cargo registry src");

    // Populate 52,000 zero-byte entries across 104 shards (exceeding old 50,000 hard drop).
    for shard in 0..104_usize {
        let shard_dir = src_dir.join(format!("shard_{shard:03}"));
        std::fs::create_dir_all(&shard_dir).expect("create shard");
        for idx in 0..500_usize {
            std::fs::File::create(shard_dir.join(format!("f_{idx:03}.rs"))).expect("create file");
        }
    }

    // Also place a real file 12 levels deep (exceeding old MAX_DIR_DEPTH = 8).
    let mut deep_dir = registry_dir.clone();
    for lvl in 1..=12 {
        deep_dir = deep_dir.join(format!("d{lvl}"));
    }
    std::fs::create_dir_all(&deep_dir).expect("create depth 12");
    let deep_file = deep_dir.join("deep.crate");
    std::fs::write(&deep_file, vec![7u8; 4096]).expect("write deep file");
    let expected_deep_bytes = expected_physical_file_bytes(&deep_file);

    let profile = PlatformProfile::detect();
    let snaps = capture_hot_dir_snapshots(&paths, &profile);
    let reg_snap = snaps
        .iter()
        .find(|s| s.dir_path == registry_dir.to_string_lossy())
        .expect("52k-entry registry snapshot must not be dropped");

    assert_eq!(reg_snap.file_count, 52_001);
    assert_eq!(reg_snap.size_bytes, expected_deep_bytes);
    assert_eq!(reg_snap.category, "DevCache");

    // Bounded hardlink tracking still dedups repeated hardlinks without unbounded growth.
    let dedup_tmp = TempDir::new().expect("dedup tempdir");
    let dedup_paths = StandardPaths::for_home(dedup_tmp.path().to_path_buf());
    let hf_dir = dedup_paths.home.join(".cache").join("huggingface");
    std::fs::create_dir_all(&hf_dir).expect("create hf dir");
    let orig = hf_dir.join("weights.bin");
    std::fs::write(&orig, vec![3u8; 8192]).expect("write weights");
    std::fs::hard_link(&orig, hf_dir.join("weights_link.bin")).expect("hardlink");
    let opts = SnapshotOptions {
        max_tracked_hardlinks: 1,
        ..SnapshotOptions::default()
    };
    let hl_snaps = capture_hot_dir_snapshots_with_options(&dedup_paths, &profile, &opts);
    let hf_snap = hl_snaps
        .iter()
        .find(|s| s.dir_path == hf_dir.to_string_lossy())
        .expect("hf snap");
    assert_eq!(hf_snap.file_count, 1);
    assert_eq!(hf_snap.size_bytes, expected_physical_file_bytes(&orig));
}

#[cfg(unix)]
#[test]
fn snapshotter_measures_allocated_blocks_instead_of_apparent_sparse_len() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let ollama_dir = paths.home.join(".ollama");
    std::fs::create_dir_all(&ollama_dir).expect("create ollama dir");

    let sparse_path = ollama_dir.join("sparse_model.gguf");
    let sparse_file = std::fs::File::create(&sparse_path).expect("create sparse");
    sparse_file
        .set_len(8 * 1024 * 1024)
        .expect("set sparse apparent length");

    let real_path = ollama_dir.join("manifest.json");
    std::fs::write(&real_path, vec![5u8; 4096]).expect("write manifest");
    let expected_real_bytes = expected_physical_file_bytes(&real_path);

    let profile = PlatformProfile::detect();
    let snaps = capture_hot_dir_snapshots(&paths, &profile);
    let ollama_snap = snaps
        .iter()
        .find(|s| s.dir_path == ollama_dir.to_string_lossy())
        .expect("ollama snap");

    assert_eq!(ollama_snap.file_count, 2);
    assert_eq!(ollama_snap.category, "AiModel");
    assert_eq!(ollama_snap.size_bytes, expected_real_bytes);
    assert!(
        ollama_snap.size_bytes < 1024 * 1024,
        "8 MiB sparse hole must not report apparent 8 MiB: {}",
        ollama_snap.size_bytes
    );
}

#[test]
fn collect_watch_candidates_covers_var_log_docker_wsl_ollama_and_huggingface() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));

    // Linux candidates (with and without system roots)
    let mut linux_profile = PlatformProfile::detect();
    linux_profile.os = OsKind::Linux(LinuxDistro::Ubuntu);

    let user_only_linux = collect_watch_candidates(&paths, &linux_profile, false);
    assert!(
        user_only_linux
            .iter()
            .any(|(p, cat)| p == &paths.home.join(".ollama") && *cat == "AiModel")
    );
    assert!(
        user_only_linux
            .iter()
            .any(|(p, cat)| p == &paths.home.join(".cache/huggingface") && *cat == "AiModel")
    );
    assert!(
        user_only_linux
            .iter()
            .any(|(p, cat)| p == &paths.home.join(".local/share/docker") && *cat == "Container")
    );
    assert!(
        !user_only_linux
            .iter()
            .any(|(p, _)| p == &PathBuf::from("/var/log"))
    );

    let full_linux = collect_watch_candidates(&paths, &linux_profile, true);
    assert!(
        full_linux
            .iter()
            .any(|(p, cat)| p == &PathBuf::from("/var/log") && *cat == "Logs")
    );
    assert!(
        full_linux
            .iter()
            .any(|(p, cat)| p == &PathBuf::from("/var/lib/docker") && *cat == "Container")
    );

    // macOS candidates
    let mut mac_profile = PlatformProfile::detect();
    mac_profile.os = OsKind::MacOs {
        version: "15.0".to_string(),
    };
    let full_mac = collect_watch_candidates(&paths, &mac_profile, true);
    assert!(
        full_mac
            .iter()
            .any(|(p, cat)| p == &PathBuf::from("/var/log") && *cat == "Logs")
    );
    assert!(full_mac.iter().any(|(p, cat)| {
        p == &paths.home.join("Library/Containers/com.docker.docker/Data") && *cat == "Container"
    }));
    assert!(
        full_mac
            .iter()
            .any(|(p, cat)| p == &paths.home.join(".ollama") && *cat == "AiModel")
    );

    // Windows candidates including WSL distro LocalState\ext4.vhdx detection
    let wsl_local_state = paths
        .home
        .join("AppData")
        .join("Local")
        .join("Packages")
        .join("CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc")
        .join("LocalState");
    std::fs::create_dir_all(&wsl_local_state).expect("create wsl state");
    std::fs::write(wsl_local_state.join("ext4.vhdx"), b"vhdx").expect("write marker");

    let mut win_profile = PlatformProfile::detect();
    win_profile.os = OsKind::Windows {
        build: "26100".to_string(),
    };
    let full_win = collect_watch_candidates(&paths, &win_profile, true);
    assert!(
        full_win
            .iter()
            .any(|(p, cat)| p == &paths.home.join("AppData/Local/Docker") && *cat == "Container")
    );
    assert!(
        full_win
            .iter()
            .any(|(p, cat)| p == &paths.home.join("AppData/Local/lxss") && *cat == "Container")
    );
    assert!(
        full_win
            .iter()
            .any(|(p, cat)| p == &paths.home.join("AppData/Local/Ollama") && *cat == "AiModel")
    );
    assert!(
        full_win
            .iter()
            .any(|(p, cat)| p == &wsl_local_state && *cat == "Container")
    );
}
