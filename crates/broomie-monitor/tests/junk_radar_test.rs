use std::path::PathBuf;
use std::sync::Mutex;

use broomie_monitor::{
    IoTracker, JunkReport, MonitorError, TimerCommandRunner, build_junk_report,
    capture_hot_dir_snapshots, install_radar_timer, radar_timer_status, uninstall_radar_timer,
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
    std::fs::write(cache_root.join("top.bin"), vec![1u8; 1000]).unwrap();
    std::fs::write(pip_cache.join("wheel.whl"), vec![2u8; 4000]).unwrap();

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

    assert_eq!(pip_snap.size_bytes, 4000);
    assert_eq!(root_snap.size_bytes, 1000);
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

    for i in 0..20 {
        std::fs::write(sub_cache.join(format!("file_{i:02}.bin")), vec![1u8; 256]).unwrap();
    }
    std::fs::write(pip_cache.join("wheel.whl"), vec![2u8; 4096]).unwrap();

    // Symlink inside ~/.cache pointing outside must never be followed.
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("giant.bin"), vec![9u8; 65_536]).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, cache_root.join("sym_outside")).unwrap();

    let profile = PlatformProfile::detect();

    // With entry cap 10, `cache_root` (>20 entries) hits the cap and must be omitted cleanly,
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
    assert_eq!(pip_snap.size_bytes, 4096);

    // With entry cap 100, `cache_root` succeeds with exact byte total (20 * 256 = 5120),
    // excluding `pip_cache` (via canonical root + relative join) and `sym_outside`.
    let full_snaps = capture_hot_dir_snapshots_with_entry_limit(&paths, &profile, 100);
    let root_snap = full_snaps
        .iter()
        .find(|s| s.dir_path == cache_root.to_string_lossy())
        .expect("uncapped cache root snap");
    assert_eq!(root_snap.size_bytes, 20 * 256);
    assert_eq!(root_snap.file_count, 20);
}
