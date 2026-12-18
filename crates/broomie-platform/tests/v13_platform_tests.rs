use std::path::{Path, PathBuf};

use broomie_platform::{
    AppGroupSource, FileLockReport, MockProcessBackend, PickedWindowTarget, PlatformError,
    ProcessInfo, ProcessInspector, ProcessSignaler, ProcessStatus, SignalKind, SysProcessBackend,
    classify_windows_app_group, ensure_not_critical_sleep_target, inspect_file_locks_userspace,
    parse_linux_cgroup_v2, parse_macos_bundle_group, pick_window_target, resolve_process_app_group,
    validate_unprivileged_renice,
};
#[cfg(target_os = "linux")]
use broomie_platform::{inspect_window_at_pid, lower_process_priority_unprivileged};

fn make_proc(pid: u32, ppid: Option<u32>, name: &str, exe: Option<&str>) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        pgid: Some(pid),
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: exe.map(PathBuf::from),
        cwd: None,
        status: ProcessStatus::Sleeping,
        cpu_percent: 0.0,
        memory_bytes: 2048,
        written_bytes: 0,
        start_time_secs: 1000,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    }
}

#[test]
fn cgroup_and_bundle_app_grouping_parsers_cover_all_os_patterns() {
    let gnome_scope = parse_linux_cgroup_v2(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-4210.scope\n",
        "firefox",
        Some(Path::new("/usr/lib/firefox/firefox")),
    );
    assert_eq!(gnome_scope.source, AppGroupSource::SystemdCgroup);
    assert_eq!(gnome_scope.group_id, "systemd:firefox");
    assert!(!gnome_scope.is_background_service);

    let flatpak = parse_linux_cgroup_v2(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-9876.scope\n",
        "firefox-bin",
        None,
    );
    assert_eq!(flatpak.source, AppGroupSource::Flatpak);
    assert_eq!(flatpak.group_id, "flatpak:org.mozilla.firefox");
    assert_eq!(flatpak.display_name, "Firefox");
    assert!(!flatpak.is_background_service);

    let snap = parse_linux_cgroup_v2(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/snap.code.code-1234.scope\n",
        "code",
        None,
    );
    assert_eq!(snap.source, AppGroupSource::Snap);
    assert_eq!(snap.group_id, "snap:code");
    assert_eq!(snap.display_name, "Code");

    let svc = parse_linux_cgroup_v2(
        "0::/user.slice/user-1000.slice/user@1000.service/session.slice/pipewire.service\n",
        "pipewire",
        Some(Path::new("/usr/bin/pipewire")),
    );
    assert_eq!(svc.source, AppGroupSource::SystemdCgroup);
    assert_eq!(svc.group_id, "systemd:pipewire.service");
    assert!(svc.is_background_service);

    let session_fallback = parse_linux_cgroup_v2(
        "0::/user.slice/user-1000.slice/user@1000.service\n",
        "cargo",
        Some(Path::new("/usr/bin/cargo")),
    );
    assert_eq!(session_fallback.source, AppGroupSource::ParentExecutable);
    assert_eq!(session_fallback.group_id, "exe:cargo");

    let mac_xpc = parse_macos_bundle_group(
        Some(Path::new(
            "/Applications/Safari.app/Contents/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent",
        )),
        Some("com.apple.Safari"),
        Some("Safari"),
    )
    .expect("macOS XPC inside .app rolls up into parent .app");
    assert_eq!(mac_xpc.source, AppGroupSource::MacAppBundle);
    assert_eq!(mac_xpc.group_id, "macos-bundle:com.apple.Safari");
    assert_eq!(mac_xpc.display_name, "Safari");
    assert!(!mac_xpc.is_background_service);

    let mac_agent = parse_macos_bundle_group(
        Some(Path::new("/Library/LaunchAgents/com.example.sync.plist")),
        Some("com.example.sync"),
        None,
    )
    .expect("LaunchAgent classified as background service");
    assert!(mac_agent.is_background_service);

    assert!(
        parse_macos_bundle_group(Some(Path::new("/usr/local/bin/rg")), None, None).is_none(),
        "plain CLI binary without .app or plist id should return None"
    );

    let win_aumid = classify_windows_app_group(
        Some("Microsoft.WindowsTerminal_8wekyb3d8bbwe!App"),
        Some(Path::new(
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe",
        )),
        "WindowsTerminal.exe",
    );
    assert_eq!(win_aumid.source, AppGroupSource::WindowsAppUserModel);
    assert_eq!(win_aumid.display_name, "WindowsTerminal");
    assert!(!win_aumid.is_background_service);

    let win_svc = classify_windows_app_group(None, None, "svchost.exe");
    assert_eq!(win_svc.source, AppGroupSource::WindowsJobOrExe);
    assert!(win_svc.is_background_service);
}

#[test]
fn sigstop_and_sigcont_reject_critical_sleep_targets_and_toggle_user_apps() {
    let mut procs = vec![
        make_proc(1, None, "systemd", None),
        make_proc(100, Some(1), "zsh", None),
        make_proc(200, Some(100), "broomie", None),
        make_proc(500, Some(1), "firefox", Some("/usr/bin/firefox")),
    ];
    let critical_names = [
        "systemd",
        "launchd",
        "WindowServer",
        "dwm.exe",
        "csrss.exe",
        "pipewire",
        "wireplumber",
        "pulseaudio",
        "coreaudiod",
        "sway",
        "Hyprland",
        "kwin_wayland",
        "gnome-shell",
        "dbus-daemon",
        "kworker/u8:2",
    ];
    for (idx, name) in critical_names.iter().enumerate() {
        procs.push(make_proc(1000 + idx as u32, Some(1), name, None));
    }

    let mock = MockProcessBackend::new(procs, 200);

    // Self, ancestor, and PID 1 refused.
    assert!(matches!(
        mock.send_signal(1, SignalKind::SigStop),
        Err(PlatformError::ProtectedProcess { .. })
    ));
    assert!(matches!(
        mock.send_signal(100, SignalKind::SigStop),
        Err(PlatformError::ProtectedProcess { .. })
    ));
    assert!(matches!(
        mock.send_signal(200, SignalKind::SigStop),
        Err(PlatformError::ProtectedProcess { .. })
    ));

    // Every critical sleep target refused.
    for (idx, name) in critical_names.iter().enumerate() {
        let pid = 1000 + idx as u32;
        let err = mock
            .send_signal(pid, SignalKind::SigStop)
            .expect_err("critical sleep target must be protected from SigStop");
        assert!(
            matches!(err, PlatformError::ProtectedProcess { .. }),
            "expected ProtectedProcess for {name}, got {err:?}",
        );
    }

    // Normal user app process can be paused and resumed cleanly.
    mock.send_signal(500, SignalKind::SigStop)
        .expect("pause firefox");
    let stopped = mock
        .inspect_process_light(500)
        .expect("inspect")
        .expect("firefox alive");
    assert_eq!(stopped.status, ProcessStatus::Stopped);

    mock.send_signal(500, SignalKind::SigCont)
        .expect("resume firefox");
    let resumed = mock
        .inspect_process_light(500)
        .expect("inspect")
        .expect("firefox alive");
    assert_eq!(resumed.status, ProcessStatus::Sleeping);
}

#[test]
fn validate_unprivileged_renice_never_boosts_and_protects_critical_processes() {
    let worker = make_proc(4242, Some(1), "cargo-build", None);
    let protected = vec![0, 1, 200, 300];

    // Valid lowering 0 -> 10, 5 -> 19
    assert!(validate_unprivileged_renice(&worker, &protected, 0, 10, false).is_ok());
    assert!(validate_unprivileged_renice(&worker, &protected, 5, 5, false).is_ok());
    assert!(validate_unprivileged_renice(&worker, &protected, 5, 19, false).is_ok());

    // Out-of-range nice (< 0 or > 19) rejected.
    assert!(validate_unprivileged_renice(&worker, &protected, 0, -1, false).is_err());
    assert!(validate_unprivileged_renice(&worker, &protected, 0, 20, false).is_err());

    // Priority boost (< current_nice) rejected.
    assert!(validate_unprivileged_renice(&worker, &protected, 10, 5, false).is_err());

    // Realtime scheduler rejected.
    assert!(matches!(
        validate_unprivileged_renice(&worker, &protected, 0, 10, true),
        Err(PlatformError::ProtectedProcess { .. })
    ));

    // Critical target rejected.
    let pipewire = make_proc(600, Some(1), "pipewire", None);
    assert!(matches!(
        ensure_not_critical_sleep_target(&pipewire),
        Err(PlatformError::ProtectedProcess { .. })
    ));
    assert!(matches!(
        validate_unprivileged_renice(&pipewire, &protected, 0, 10, false),
        Err(PlatformError::ProtectedProcess { .. })
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn live_linux_sigstop_sigcont_and_unprivileged_renice_on_child() {
    let mut child = std::process::Command::new("sleep")
        .arg("20")
        .spawn()
        .expect("spawn sleep");
    let pid = child.id();

    let backend = SysProcessBackend::new();

    // Protected self and PID 1 fail closed for SigStop and renice.
    assert!(matches!(
        backend.send_signal(1, SignalKind::SigStop),
        Err(PlatformError::ProtectedProcess { .. })
    ));
    assert!(matches!(
        backend.send_signal(backend.current_pid(), SignalKind::SigStop),
        Err(PlatformError::ProtectedProcess { .. })
    ));
    assert!(matches!(
        lower_process_priority_unprivileged(1, 10),
        Err(PlatformError::ProtectedProcess { .. })
    ));
    assert!(matches!(
        lower_process_priority_unprivileged(backend.current_pid(), 10),
        Err(PlatformError::ProtectedProcess { .. })
    ));

    // Lower child priority to 10 (unprivileged), then verify boost to 5 is denied.
    let applied = lower_process_priority_unprivileged(pid, 10).expect("lower child priority");
    assert_eq!(applied, 10);
    assert!(
        lower_process_priority_unprivileged(pid, 5).is_err(),
        "must refuse priority boost from 10 to 5"
    );

    // Pause child with SigStop, confirm Stopped state, resume with SigCont.
    backend
        .send_signal(pid, SignalKind::SigStop)
        .expect("SigStop child");
    let stop_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let stopped_info = loop {
        let info = backend
            .inspect_process_light(pid)
            .expect("inspect")
            .expect("child present");
        if info.status == ProcessStatus::Stopped || std::time::Instant::now() >= stop_deadline {
            break info;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert_eq!(stopped_info.status, ProcessStatus::Stopped);

    backend
        .send_signal(pid, SignalKind::SigCont)
        .expect("SigCont child");
    let cont_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let resumed_info = loop {
        let info = backend
            .inspect_process_light(pid)
            .expect("inspect")
            .expect("child present");
        if info.status != ProcessStatus::Stopped || std::time::Instant::now() >= cont_deadline {
            break info;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert_ne!(resumed_info.status, ProcessStatus::Stopped);

    // Live resolve_process_app_group & window fallback on child.
    let group = resolve_process_app_group(&resumed_info);
    assert!(!group.group_id.is_empty());

    let picked = inspect_window_at_pid(pid, &backend)
        .expect("inspect_window_at_pid")
        .expect("child picked");
    assert_eq!(picked.pid, pid);

    drop(child.kill());
    drop(child.wait());
}

#[test]
fn locks_and_window_pick_dtos_roundtrip_and_graceful_fallback() {
    let backend = SysProcessBackend::new();
    let self_pid = backend.current_pid();
    let self_info = backend
        .inspect_process_light(self_pid)
        .expect("inspect self")
        .expect("self exists");
    let group = resolve_process_app_group(&self_info);
    assert!(!group.group_id.is_empty());

    let empty_locks = inspect_file_locks_userspace(&[], &backend).expect("empty targets");
    assert!(empty_locks.holders.is_empty());
    let json = serde_json::to_string(&empty_locks).expect("serialize FileLockReport");
    let parsed: FileLockReport = serde_json::from_str(&json).expect("deserialize FileLockReport");
    assert_eq!(parsed, empty_locks);

    // pick_window_target never crashes even in headless CI environments.
    let _ = pick_window_target(&backend).expect("pick_window_target should not error");

    let target = PickedWindowTarget {
        pid: 42,
        process_name: "demo".to_string(),
        window_title: Some("Demo".to_string()),
        exe: None,
        app_identifier: Some("exe:demo".to_string()),
        source: "pid-fallback".to_string(),
    };
    let tjson = serde_json::to_string(&target).expect("serialize PickedWindowTarget");
    let tparsed: PickedWindowTarget =
        serde_json::from_str(&tjson).expect("deserialize PickedWindowTarget");
    assert_eq!(tparsed, target);
}
