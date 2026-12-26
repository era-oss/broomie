//! Platform abstraction layer for `broomie`.
//!
//! Provides OS/distro/toolchain detection ([`PlatformProfile`]), OS-standard and template
//! path resolution ([`StandardPaths`]), per-action privilege elevation ([`ElevationPlan`]),
//! and cross-platform process inspection/signaling ([`ProcessInspector`], [`ProcessSignaler`]).

pub mod cloud;
pub mod cmd;
pub mod context_menus;
pub mod cow;
pub mod crypto_sign;
pub mod detect;
pub mod elevation;
pub mod error;
pub mod fs_probe;
#[cfg(feature = "http-client")]
pub mod http;
pub mod i18n;
pub mod keychain;
pub mod locks;
pub mod notifications;
pub mod paths;
pub mod permissions;
pub mod plist;
pub mod process;
pub mod sandbox;
pub mod trust;
pub mod window_pick;
pub mod zstd_frame;

pub use cloud::{
    CloudHydrationState, CloudProvider, DehydrateOutcome, dehydrate_cloud_file,
    detect_cloud_provider_for_path, is_cloud_placeholder, is_cloud_placeholder_metadata,
    is_cloud_placeholder_metadata_at, is_macos_cloud_placeholder_raw,
    resolve_windows_dehydrate_attributes,
};
pub use cmd::{
    BoundedCommandError, BoundedCommandOutput, apply_enriched_path,
    candidate_toolchain_bin_dirs_for_home, enriched_path_os, extra_toolchain_bin_dirs,
    find_executable_in_dirs, find_executable_in_enriched_path, is_executable_file, merge_path_dirs,
    run_command_bounded, run_command_bounded_in_dir, run_command_bounded_in_dir_with_cancel,
    run_command_bounded_os, run_command_bounded_os_in_dir, run_command_bounded_os_with_cancel,
};
pub use cow::try_cow_clone_file;
pub use crypto_sign::{
    CryptoSignError, ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ED25519_SIGNATURE_LEN,
    Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, MINISIGN_KEY_ID_LEN, MinisignAlgorithm,
    MinisignPublicKey, MinisignSignature, MinisignVerified, blake2b512, decode_base64, decode_hex,
    decode_hex_zeroizing, encode_base64, encode_hex, generate_keypair, sign_bytes, verify_bytes,
    verify_minisign_signature,
};
pub use detect::{
    DevToolchain, ElevationTool, LinuxDistro, OsKind, PackageManager, PlatformProfile,
    PrivilegeLevel,
};
pub use elevation::{
    ElevationCommandOutput, ElevationCredential, ElevationExecOutcome, ElevationPassword,
    ElevationPlan, ElevationRunner, MockElevationRunner, SupportStatus, SystemElevationRunner,
};
pub use error::PlatformError;
#[cfg(unix)]
pub use fs_probe::is_fd_read_only_filesystem;
pub use fs_probe::{
    ApfsFirmlink, MountedVolumeInfo, collect_mount_points_under, dir_device_id,
    firmlink_twin_exclusions, is_container_or_vm_storage_path, is_read_only_filesystem,
    list_mounted_volumes, parse_apfs_firmlinks, path_device_id, resolve_linux_base_block_device,
    resolve_linux_base_block_device_in,
};
#[cfg(feature = "http-client")]
pub use http::{
    DEFAULT_USER_AGENT, HttpClientError, HttpMethod, HttpRequestOptions, HttpResponse,
    HttpStreamSummary, IpCidr, SsrfPolicy, execute as execute_http, is_redirect_host_allowed,
    stream_to_writer as stream_http_to_writer,
};
pub use i18n::{Language, detect_language_from_env, detect_system_language};
pub use keychain::{
    KeychainBackend, MAX_KEYCHAIN_IDENTIFIER_LEN, MockKeychainBackend, OsKeychainBackend,
    validate_keychain_identifier,
};
pub use locks::{
    FileLockHolder, FileLockReport, ProcFdInput, ProcLockEntry, inspect_file_locks_userspace,
    parse_lsof_lock_output, parse_proc_locks, parse_proc_locks_and_fds,
};
pub use notifications::{
    DesktopNotification, NotificationOutcome, NotificationUrgency,
    is_desktop_notification_supported, send_desktop_notification,
};
pub use paths::{StandardPaths, is_real_home_dir};
pub use permissions::{
    HelperProbeStatus, MACOS_SETTINGS_ACCESSIBILITY, MACOS_SETTINGS_APP_MANAGEMENT,
    MACOS_SETTINGS_AUTOMATION, MACOS_SETTINGS_FILES_AND_FOLDERS, MACOS_SETTINGS_FULL_DISK_ACCESS,
    MacosSignatureProbeInfo, MacosSigningKindSummary, PathProbeOutcome, PermissionEntry,
    PermissionHostProbe, PermissionId, PermissionRequirement, PermissionStatus,
    SystemPermissionProbe, SystemPermissionsSnapshot, TouchIdProbeStatus,
    WindowsPrivilegeProbeStatus, grant_all_missing_permissions, grant_all_missing_permissions_with,
    grant_single_permission, grant_single_permission_with, inspect_system_permissions_with,
    inspect_system_permissions_with_lang, inspect_touchid_probe_status,
    inspect_touchid_probe_status_at, parse_macos_codesign_output, parse_pam_tid_enabled,
    parse_tcc_allowed_rows, parse_tcc_allowed_rows_for_clients, probe_system_permissions,
    sqlite_immutable_uri,
};
pub use plist::{
    MAX_PLIST_FILE_BYTES, PlistError, PlistValue, encode_bplist00, parse_plist_bytes,
    parse_plist_file, parse_plist_str,
};
#[cfg(target_os = "windows")]
pub use process::WindowsJobGuard;
#[cfg(target_os = "macos")]
pub use process::macos_pid_uid;
pub use process::mock::{MockProcessBackend, RecordedSignal};
pub use process::{
    AppGroupKind, AppGroupSource, ProcessAppGroupMetadata, ProcessGroupKey, ProcessInfo,
    ProcessInspector, ProcessSignaler, ProcessStatus, SignalKind, SysProcessBackend,
    classify_windows_app_group, compute_protected_ancestors, ensure_not_critical_sleep_target,
    extract_macos_app_bundle_name, is_critical_session_process, is_critical_sleep_target,
    is_live_process_realtime_scheduled, is_process_realtime_scheduled,
    lower_process_priority_unprivileged, parse_linux_cgroup_v2, parse_macos_bundle_group,
    resolve_process_app_group, validate_unprivileged_renice,
};
pub use sandbox::{
    LANDLOCK_ACCESS_NET_BIND_TCP, LANDLOCK_ACCESS_NET_CONNECT_TCP, LANDLOCK_MIN_NET_ABI,
    NetworkIsolationScope, PROTECTED_HOME_SENSITIVE_REL_PATHS, SandboxBackend,
    SandboxBackendPreference, SandboxCapabilityInput, SandboxCapabilityReport, SandboxError,
    SandboxExecutionPlan, SandboxOs, SandboxPolicy, SandboxPolicyRequest, SandboxSpawnOptions,
    SandboxStdio, SandboxedChild, WINDOWS_APPCONTAINER_PROFILE_NAME, WindowsConfinementMode,
    WindowsPipeWiringPlan, WindowsSandboxPlan, build_linux_bwrap_args,
    build_sandbox_capability_report, build_sandbox_execution_plan, build_windows_pipe_wiring_plan,
    build_windows_sandbox_plan, build_windows_sandbox_plan_for_mode,
    derive_protected_sensitive_paths, discover_git_worktree_root, escape_sbpl_string,
    find_bwrap_executable, is_protected_os_root, is_protected_sensitive_path,
    is_windows_style_path_str, landlock_ruleset_config_for_abi, normalize_sandbox_path_str,
    path_starts_with, path_starts_with_os, path_strip_prefix, path_strip_prefix_os, paths_equal_os,
    probe_linux_landlock_abi, probe_windows_appcontainer_available, quote_windows_arg,
    render_macos_seatbelt_profile, select_sandbox_backend_for_os, spawn_sandboxed_command,
    truncate_path_for_error, validate_sandbox_command,
};
pub use trust::{
    BinaryTrustInfo, Sha256, TrustStatus, VolumeSanitizationProfile, normalize_usrmerge_path,
    parse_apk_who_owns_output, parse_flatpak_owner_from_path, parse_macos_codesign_info,
    parse_nix_store_owner_from_path, parse_snap_owner_from_path, parse_windows_authenticode_json,
    parse_xbps_owner_output, parse_zypper_owner_output, probe_volume_sanitization_profile,
    sha256_bytes, sha256_file_hex, sha256_hex, verify_binary_trust_local,
};
pub use window_pick::{
    MacosCgWindowCandidate, PickedWindowTarget, has_xdg_desktop_portal_from_dbus,
    inspect_window_at_pid, parse_gnome_introspect_windows_dbus, parse_gnome_window_calls_list_dbus,
    parse_hyprland_activewindow_json, parse_kdotool_window_fields, parse_macos_frontmost_osascript,
    parse_sway_tree_focused_json, parse_xprop_net_active_window, parse_xprop_window_pid_and_title,
    pick_window_target, select_macos_cgwindow_at_point,
};
pub use zstd_frame::{compress_zstd_frame, decompress_zstd_frame};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::process::linux::{
        parse_proc_net_tcp, parse_proc_stat, parse_proc_stat_fields, proc_stat_state_to_status,
    };
    use crate::process::macos::parse_lsof_ports;
    use crate::process::windows::parse_netstat_listening_ports;
    use crate::process::{
        ProcessInfo, ProcessInspector, ProcessSignaler, ProcessStatus, SignalKind,
        SysProcessBackend,
    };
    use crate::{MockProcessBackend, RecordedSignal};

    fn make_proc(pid: u32, ppid: Option<u32>, pgid: Option<u32>, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            pgid,
            name: name.to_string(),
            cmd: vec![name.to_string()],
            exe: None,
            cwd: Some(PathBuf::from("/tmp")),
            status: ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 100,
            run_time_secs: 10,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn parse_proc_stat_handles_spaces_and_parens_in_comm() {
        let line = "4210 (Web Content (1)) Z 1200 4210 1200 0 -1 4194304 0 0 0 0";
        let stat = parse_proc_stat(line).expect("should parse proc stat");
        assert_eq!(stat.pid, 4210);
        assert_eq!(stat.comm, "Web Content (1)");
        assert_eq!(stat.state, 'Z');
        assert_eq!(stat.ppid, 1200);
        assert_eq!(stat.pgid, 4210);
        assert_eq!(stat.process_status(), ProcessStatus::Zombie);
        assert_eq!(parse_proc_stat_fields(line), Some(('Z', 1200, 4210)));
        assert_eq!(proc_stat_state_to_status('Z'), ProcessStatus::Zombie);
        assert_eq!(proc_stat_state_to_status('R'), ProcessStatus::Running);
        assert_eq!(proc_stat_state_to_status('D'), ProcessStatus::Sleeping);
        assert_eq!(proc_stat_state_to_status('t'), ProcessStatus::Stopped);
        assert_eq!(proc_stat_state_to_status('I'), ProcessStatus::Idle);
        assert!(parse_proc_stat_fields("invalid line").is_none());
    }

    #[test]
    fn parse_proc_net_tcp_extracts_listening_sockets_only() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 98765 1 00000000 100 0 0 10 0
   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 55555 1 00000000 100 0 0 10 0
   2: 00000000:1435 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 00000000 100 0 0 10 0
   3: 00000000000000000000000000000000:1F91 00000000000000000000000000000000:0000 0a 00000000:00000000 00:00000000 00000000 1000 0 77777
   4: short_line 0100007F:0050 00000000:0000 0A
   5: 00000000:0000 00000000:0000 0A 0 0 0 0 0 88888
";
        let map = parse_proc_net_tcp(sample);
        assert_eq!(map.get(&98765), Some(&3000));
        assert_eq!(map.get(&12345), Some(&5173));
        assert_eq!(map.get(&77777), Some(&8081));
        assert!(!map.contains_key(&55555));
        assert!(!map.contains_key(&88888));
    }

    #[test]
    fn parse_lsof_and_netstat_ports() {
        let lsof_out = "\
p101
n127.0.0.1:3000
n[::1]:5173
p202
n*:8080
";
        let mac_ports = parse_lsof_ports(lsof_out);
        assert_eq!(mac_ports.get(&101), Some(&vec![3000, 5173]));
        assert_eq!(mac_ports.get(&202), Some(&vec![8080]));

        let netstat_out = "\
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       700
  TCP    127.0.0.1:5173         0.0.0.0:0              LISTENING       900
  TCP    127.0.0.1:5173         127.0.0.1:49999        ESTABLISHED     900
";
        let win_ports = parse_netstat_listening_ports(netstat_out);
        assert_eq!(win_ports.get(&700), Some(&vec![135]));
        assert_eq!(win_ports.get(&900), Some(&vec![5173]));
    }

    #[test]
    fn mock_process_backend_protections_and_tree_kill() {
        let procs = vec![
            make_proc(1, None, Some(1), "systemd"),
            make_proc(100, Some(1), Some(100), "kitty"),
            make_proc(200, Some(100), Some(200), "zsh"),
            make_proc(300, Some(200), Some(300), "broomie"),
            make_proc(400, Some(1), Some(400), "claude"),
            make_proc(401, Some(400), Some(400), "mcp-server"),
            make_proc(402, Some(401), Some(400), "chrome-headless"),
        ];
        let mock = MockProcessBackend::new(procs, 300);

        let protected = mock.protected_ancestor_pids();
        assert!(protected.contains(&0));
        assert!(protected.contains(&1));
        assert!(protected.contains(&100));
        assert!(protected.contains(&200));
        assert!(protected.contains(&300));

        assert!(mock.send_signal(1, SignalKind::SigKill).is_err());
        assert!(mock.send_signal(200, SignalKind::SigTerm).is_err());
        assert!(mock.send_signal(300, SignalKind::SigKill).is_err());

        let killed = mock
            .terminate_tree(400, false)
            .expect("tree terminate should succeed");
        assert_eq!(killed, vec![402, 401, 400]);
        assert!(!mock.is_process_alive(400));
        assert!(!mock.is_process_alive(401));
        assert!(!mock.is_process_alive(402));

        let signals = mock.recorded_signals();
        assert_eq!(
            signals,
            vec![
                RecordedSignal::Pid {
                    pid: 402,
                    signal: SignalKind::SigTerm,
                },
                RecordedSignal::Pid {
                    pid: 401,
                    signal: SignalKind::SigTerm,
                },
                RecordedSignal::Pid {
                    pid: 400,
                    signal: SignalKind::SigTerm,
                },
            ]
        );
    }

    #[test]
    fn sys_process_backend_lists_self_and_ancestors() {
        let sys = SysProcessBackend::new();
        let pid = sys.current_pid();
        assert!(sys.is_process_alive(pid));
        let procs = sys.list_processes().expect("list_processes should work");
        assert!(procs.iter().any(|p| p.pid == pid));
        let protected = sys.protected_ancestor_pids();
        assert!(protected.contains(&pid));
        assert!(protected.contains(&1));

        // Second refresh reuses persistent sysinfo::System instance without errors.
        let procs2 = sys
            .list_processes()
            .expect("second list_processes should work");
        assert!(procs2.iter().any(|p| p.pid == pid));

        // Own PGID and PGID 0/1 must be rejected by send_signal_pgid.
        assert!(sys.send_signal_pgid(0, SignalKind::SigTerm).is_err());
        assert!(sys.send_signal_pgid(1, SignalKind::SigTerm).is_err());
        if let Some(self_pgid) = procs2.iter().find(|p| p.pid == pid).and_then(|p| p.pgid) {
            assert!(
                sys.send_signal_pgid(self_pgid, SignalKind::SigTerm)
                    .is_err(),
                "must refuse to signal broomie's own PGID {self_pgid}"
            );
        }
    }

    #[test]
    fn dto_serde_json_roundtrip() {
        let profile = crate::PlatformProfile::detect();
        let json = serde_json::to_string(&profile).expect("serialize PlatformProfile");
        let parsed: crate::PlatformProfile =
            serde_json::from_str(&json).expect("deserialize PlatformProfile");
        assert_eq!(parsed.os, profile.os);
        assert_eq!(parsed.arch, profile.arch);

        let proc_info = make_proc(42, Some(1), Some(42), "node");
        let pjson = serde_json::to_string(&proc_info).expect("serialize ProcessInfo");
        let pparsed: ProcessInfo = serde_json::from_str(&pjson).expect("deserialize ProcessInfo");
        assert_eq!(pparsed.pid, 42);
        assert_eq!(pparsed.name, "node");
    }
}
