use std::path::{Path, PathBuf};

use broomie_platform::cloud::{
    CloudProvider, dehydrate_cloud_file, detect_cloud_provider_for_path, is_cloud_placeholder,
    is_cloud_placeholder_metadata, is_cloud_placeholder_metadata_at,
    is_macos_cloud_placeholder_raw,
};
#[cfg(unix)]
use broomie_platform::fs_probe::is_fd_read_only_filesystem;
use broomie_platform::fs_probe::{
    collect_mount_points_under, dir_device_id, firmlink_twin_exclusions,
    is_container_or_vm_storage_path, is_read_only_filesystem, list_mounted_volumes,
    parse_apfs_firmlinks, path_device_id,
};
// Exercised only from a `#[cfg(unix)]` block below.
#[cfg(unix)]
use broomie_platform::fs_probe::{
    resolve_linux_base_block_device, resolve_linux_base_block_device_in,
};
use broomie_platform::locks::{
    ProcFdInput, inspect_file_locks_userspace, parse_lsof_lock_output, parse_proc_locks,
    parse_proc_locks_and_fds, path_matches_target, strip_linux_deleted_suffix,
};
use broomie_platform::process::mock::MockProcessBackend;
use broomie_platform::trust::{
    TrustStatus, normalize_usrmerge_path, parse_apk_who_owns_output, parse_flatpak_owner_from_path,
    parse_macos_codesign_info, parse_nix_store_owner_from_path, parse_snap_owner_from_path,
    parse_windows_authenticode_json, parse_xbps_owner_output, parse_zypper_owner_output,
    probe_volume_sanitization_profile, sha256_bytes, sha256_file_hex, sha256_hex,
    verify_binary_trust_local,
};
use broomie_platform::window_pick::{
    MacosCgWindowCandidate, has_xdg_desktop_portal_from_dbus, parse_gnome_introspect_windows_dbus,
    parse_gnome_window_calls_list_dbus, parse_hyprland_activewindow_json,
    parse_kdotool_window_fields, parse_macos_frontmost_osascript, parse_sway_tree_focused_json,
    parse_xprop_net_active_window, parse_xprop_window_pid_and_title,
    select_macos_cgwindow_at_point,
};
use tempfile::tempdir;

#[test]
fn trust_parsers_hash_and_boundary_behaviors() -> Result<(), Box<dyn std::error::Error>> {
    // NIST FIPS 180-4 SHA-256("abc").
    let expected_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(sha256_hex(b"abc"), expected_abc);
    assert_eq!(sha256_bytes(b"abc").len(), 32);

    let tmp = tempdir()?;
    let regular_bin = tmp.path().join("sample-bin");
    std::fs::write(&regular_bin, b"abc")?;

    assert_eq!(
        sha256_file_hex(&regular_bin, 1024).as_deref(),
        Some(expected_abc)
    );
    assert_eq!(sha256_file_hex(&regular_bin, 2), None);

    #[cfg(unix)]
    {
        let link_bin = tmp.path().join("link-bin");
        std::os::unix::fs::symlink(&regular_bin, &link_bin)?;
        // Never follow symlinks when hashing arbitrary untrusted paths.
        assert_eq!(sha256_file_hex(&link_bin, 1024), None);
    }

    let missing_info = verify_binary_trust_local(&tmp.path().join("does-not-exist"));
    assert_eq!(missing_info.status, TrustStatus::MissingBinary);

    let local_info = verify_binary_trust_local(&regular_bin);
    assert_ne!(local_info.status, TrustStatus::VerifiedOs);

    let vol_profile = probe_volume_sanitization_profile(tmp.path());
    assert!(!vol_profile.nist_guidance.is_empty());

    // Windows Authenticode JSON parser across all verdict classes.
    let ms_signed = parse_windows_authenticode_json(
        r#"{"Status":"Valid","Subject":"CN=Microsoft Corporation, O=Microsoft"}"#,
        Some("deadbeef".to_string()),
    );
    assert_eq!(ms_signed.status, TrustStatus::VerifiedOs);
    assert_eq!(ms_signed.sha256.as_deref(), Some("deadbeef"));

    let third_party = parse_windows_authenticode_json(
        r#"{"Status":"Valid","Subject":"CN=Acme \"Tools\" Inc"}"#,
        None,
    );
    assert_eq!(third_party.status, TrustStatus::VerifiedThirdParty);
    assert_eq!(
        third_party.publisher.as_deref(),
        Some("CN=Acme \"Tools\" Inc")
    );

    let unsigned =
        parse_windows_authenticode_json(r#"{"Status":"NotSigned","Subject":null}"#, None);
    assert_eq!(unsigned.status, TrustStatus::Unsigned);

    let tampered = parse_windows_authenticode_json(r#"{"Status":"HashMismatch"}"#, None);
    assert_eq!(tampered.status, TrustStatus::InvalidSignature);

    let unparsable = parse_windows_authenticode_json("not json", None);
    assert_eq!(unparsable.status, TrustStatus::Unknown);

    // macOS codesign parser.
    let apple = parse_macos_codesign_info(
        "Authority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=not set\n",
        None,
    );
    assert_eq!(apple.status, TrustStatus::VerifiedOs);

    let dev_id = parse_macos_codesign_info(
        "Authority=Developer ID Application: Example Corp (TEAM123456)\nTeamIdentifier=TEAM123456\n",
        None,
    );
    assert_eq!(dev_id.status, TrustStatus::VerifiedThirdParty);
    assert_eq!(dev_id.authority.as_deref(), Some("TEAM123456"));

    let adhoc = parse_macos_codesign_info("Signature=adhoc\nTeamIdentifier=not set\n", None);
    assert_ne!(adhoc.status, TrustStatus::VerifiedOs);

    // Linux package path & CLI output parsers.
    assert_eq!(
        normalize_usrmerge_path(Path::new("/bin/ls")),
        PathBuf::from("/usr/bin/ls")
    );
    assert_eq!(
        normalize_usrmerge_path(Path::new("/lib64/ld-linux-x86-64.so.2")),
        PathBuf::from("/usr/lib64/ld-linux-x86-64.so.2")
    );
    assert_eq!(
        normalize_usrmerge_path(Path::new("/opt/tool/bin")),
        PathBuf::from("/opt/tool/bin")
    );

    assert_eq!(
        parse_flatpak_owner_from_path(Path::new(
            "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/active/files/bin/firefox"
        ))
        .map(|(p, _)| p),
        Some("org.mozilla.firefox".to_string())
    );
    assert_eq!(
        parse_flatpak_owner_from_path(Path::new("/var/lib/flatpak/app/../etc/passwd")),
        None
    );
    assert_eq!(
        parse_snap_owner_from_path(Path::new("/snap/firefox/1234/bin/firefox")),
        Some(("firefox".to_string(), "snap".to_string()))
    );
    assert_eq!(
        parse_snap_owner_from_path(Path::new("/snap/bin/firefox")),
        None
    );
    assert_eq!(
        parse_nix_store_owner_from_path(Path::new(
            "/nix/store/0123456789abcdef-ripgrep-14.1.0/bin/rg"
        )),
        Some(("ripgrep-14.1.0".to_string(), "nix".to_string()))
    );
    assert_eq!(
        parse_apk_who_owns_output("/usr/bin/curl is owned by curl-8.9.1-r0\n"),
        Some("curl-8.9.1-r0".to_string())
    );
    assert_eq!(
        parse_xbps_owner_output("/usr/bin/rg: ripgrep-14.1.0_1\n"),
        Some("ripgrep-14.1.0_1".to_string())
    );
    assert_eq!(
        parse_zypper_owner_output("i+ | curl | package | 8.9.1 | x86_64 | Main\n"),
        Some("curl".to_string())
    );

    Ok(())
}

#[test]
fn cloud_placeholder_and_dehydrate_boundaries() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        detect_cloud_provider_for_path(Path::new(
            "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/doc.pdf"
        )),
        Some(CloudProvider::ICloud)
    );
    assert_eq!(
        detect_cloud_provider_for_path(Path::new("/Users/alice/OneDrive - Contoso/deck.pptx")),
        Some(CloudProvider::OneDrive)
    );
    assert_eq!(
        detect_cloud_provider_for_path(Path::new("/Users/alice/Dropbox/notes.txt")),
        Some(CloudProvider::Dropbox)
    );
    assert_eq!(
        detect_cloud_provider_for_path(Path::new("/Users/alice/Google Drive/sheet.csv")),
        Some(CloudProvider::GoogleDrive)
    );
    assert_eq!(
        detect_cloud_provider_for_path(Path::new("/var/tmp/scratch.bin")),
        None
    );

    // SF_DATALESS (0x40000000) or zero allocated blocks inside cloud sync root triggers placeholder detection.
    assert!(is_macos_cloud_placeholder_raw(
        Path::new("/tmp/local.dat"),
        0x4000_0000,
        4096,
        4096
    ));
    assert!(is_macos_cloud_placeholder_raw(
        Path::new("/Users/alice/Dropbox/photo.jpg"),
        0,
        0,
        4096
    ));
    assert!(!is_macos_cloud_placeholder_raw(
        Path::new("/tmp/sparse.img"),
        0,
        0,
        4096
    ));

    let tmp = tempdir()?;
    let regular = tmp.path().join("normal.txt");
    std::fs::write(&regular, b"hello cloud")?;
    let meta = std::fs::symlink_metadata(&regular)?;
    assert!(!is_cloud_placeholder_metadata(&meta));
    assert!(!is_cloud_placeholder_metadata_at(&regular, &meta));
    assert!(!is_cloud_placeholder(&regular));
    assert!(!is_cloud_placeholder(&tmp.path().join("missing.txt")));

    // Dehydrate refuses local regular files or missing paths outside supported cloud containers cleanly.
    assert!(dehydrate_cloud_file(&regular).is_err());
    assert!(dehydrate_cloud_file(&tmp.path().join("missing.txt")).is_err());

    Ok(())
}

#[test]
fn fs_probe_mounted_volumes_firmlinks_sysfs_and_fd_ffi() -> Result<(), Box<dyn std::error::Error>> {
    let firmlinks = parse_apfs_firmlinks(
        "# comment\nUsers\tUsers\nApplications\tApplications\nLibrary/Preferences\tLibrary/Preferences\n",
    );
    assert_eq!(firmlinks.len(), 3);
    let exclusions = firmlink_twin_exclusions(Path::new("/"), &firmlinks);
    assert!(exclusions.contains(&PathBuf::from("/System/Volumes/Data/Users")));
    assert!(firmlink_twin_exclusions(Path::new("/System/Volumes/Data"), &firmlinks).is_empty());

    let volumes = list_mounted_volumes();
    assert!(
        !volumes.is_empty(),
        "host should expose at least one mounted volume"
    );

    let tmp = tempdir()?;
    let file_path = tmp.path().join("probe.dat");
    let f = std::fs::File::create(&file_path)?;
    // Only the `#[cfg(unix)]` ff probe below reads the handle.
    #[cfg(not(unix))]
    let _ = &f;

    assert!(path_device_id(&file_path).is_some());
    assert!(dir_device_id(tmp.path()).is_some());
    assert!(!is_read_only_filesystem(tmp.path()));

    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        assert!(!is_fd_read_only_filesystem(f.as_fd()));

        // Symlink must never trick is_read_only_filesystem into following target.
        let link = tmp.path().join("link-dir");
        std::os::unix::fs::symlink(tmp.path(), &link)?;
        assert!(!is_read_only_filesystem(&link));
    }

    let _mounts = collect_mount_points_under(tmp.path());

    // Simulated Linux sysfs block layout for partition -> parent device resolution.
    let sys_block = tmp.path().join("sys_block");
    let dev_part = sys_block.join("nvme0n1p2");
    std::fs::create_dir_all(&dev_part)?;
    std::fs::write(dev_part.join("partition"), "2\n")?;
    let parent_real = tmp.path().join("nvme0n1");
    std::fs::create_dir_all(&parent_real)?;
    #[cfg(unix)]
    {
        // Note `resolve_linux_base_block_device_in` inspects `<sys_class_block_root>/<dev>/partition` or `slaves`.
        assert_eq!(resolve_linux_base_block_device(""), None);
        assert_eq!(resolve_linux_base_block_device("   "), None);
        drop(resolve_linux_base_block_device_in(
            &sys_block,
            "/dev/nvme0n1p2",
        ));
    }

    let home = Path::new("/home/alice");
    assert!(is_container_or_vm_storage_path(
        Path::new("/var/lib/docker/overlay2/abc"),
        Some(home)
    ));
    assert!(is_container_or_vm_storage_path(
        Path::new("/home/alice/.local/share/containers/storage/overlay"),
        Some(home)
    ));
    assert!(is_container_or_vm_storage_path(
        Path::new("/home/alice/.orbstack/vm.img"),
        Some(home)
    ));
    assert!(!is_container_or_vm_storage_path(
        Path::new("/home/alice/Documents/notes.md"),
        Some(home)
    ));

    Ok(())
}

#[test]
fn locks_parsers_and_userspace_inspection_boundaries() -> Result<(), Box<dyn std::error::Error>> {
    let raw_locks = "\
1: POSIX  ADVISORY  WRITE 1234 08:01:987654 0 EOF
2: FLOCK  ADVISORY  READ  5678 fd:00:112233 0 EOF
invalid line
";
    let entries = parse_proc_locks(raw_locks);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].pid, 1234);
    assert_eq!(entries[0].inode, 987_654);

    assert_eq!(
        strip_linux_deleted_suffix(Path::new("/tmp/foo.db (deleted)")),
        (PathBuf::from("/tmp/foo.db"), true)
    );
    assert_eq!(
        strip_linux_deleted_suffix(Path::new("/tmp/foo.db")),
        (PathBuf::from("/tmp/foo.db"), false)
    );

    let target = PathBuf::from("/tmp/broomie-lock-test/cache.db");
    assert!(path_matches_target(
        Path::new("/tmp/broomie-lock-test/cache.db (deleted)"),
        std::slice::from_ref(&target)
    ));
    assert!(!path_matches_target(
        Path::new("/tmp/other/cache.db"),
        std::slice::from_ref(&target)
    ));

    let proc_inputs = vec![ProcFdInput {
        pid: 1234,
        process_name: "sqlite-worker".to_string(),
        exe: Some(PathBuf::from("/usr/bin/sqlite-worker")),
        fds: vec![(
            "7".to_string(),
            PathBuf::from("/tmp/broomie-lock-test/cache.db"),
            Some("rw".to_string()),
        )],
        maps_content: Some(
            "7f00-7f01 r--p 00000000 08:01 55555 /tmp/broomie-lock-test/mmap.bin\n".to_string(),
        ),
    }];
    let holders = parse_proc_locks_and_fds(
        raw_locks,
        &proc_inputs,
        &[target, PathBuf::from("/tmp/broomie-lock-test/mmap.bin")],
    );
    assert_eq!(holders.len(), 2);

    let lsof_raw = "p4321\ncworker\nf3\nar\nlW\nn/tmp/locked.sqlite\np4321\ncworker\nf3\nar\nlW\nn/tmp/locked.sqlite\n";
    let lsof_holders = parse_lsof_lock_output(lsof_raw);
    assert_eq!(lsof_holders.len(), 1);
    assert_eq!(lsof_holders[0].pid, 4321);

    // Userspace lock inspection with empty target slice returns clean empty report.
    let mock_inspector = MockProcessBackend::default();
    let empty_report = inspect_file_locks_userspace(&[], &mock_inspector)?;
    assert!(empty_report.holders.is_empty());
    assert!(!empty_report.used_helper);

    // Real open file inside tempdir should inspect cleanly without panicking or erroring.
    let tmp = tempdir()?;
    let held_path = tmp.path().join("held-by-test.lock");
    let _held_file = std::fs::File::create(&held_path)?;
    let live_report = inspect_file_locks_userspace(&[held_path], &mock_inspector)?;
    assert!(!live_report.used_helper);

    Ok(())
}

#[test]
fn window_pick_parsers_and_hit_testing_boundaries() {
    assert_eq!(
        parse_hyprland_activewindow_json(
            r#"{"pid": 4242, "title": "Terminal", "class": "Alacritty"}"#
        ),
        Some((
            4242,
            Some("Terminal".to_string()),
            Some("Alacritty".to_string())
        ))
    );
    assert_eq!(
        parse_hyprland_activewindow_json(r#"{"pid": 0, "title": "Invalid"}"#),
        None
    );

    let sway_json = r#"{"nodes":[{"focused":false,"nodes":[{"focused":true,"pid":777,"name":"Editor","app_id":"code"}]}]}"#;
    assert_eq!(
        parse_sway_tree_focused_json(sway_json),
        Some((777, Some("Editor".to_string()), Some("code".to_string())))
    );

    assert_eq!(
        parse_xprop_net_active_window("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x2a00003\n"),
        Some("0x2a00003".to_string())
    );
    assert_eq!(
        parse_xprop_net_active_window("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0\n"),
        None
    );

    assert_eq!(
        parse_xprop_window_pid_and_title(
            "_NET_WM_PID(CARDINAL) = 9001\n_NET_WM_NAME(UTF8_STRING) = \"Firefox\"\nWM_CLASS(STRING) = \"Navigator\", \"firefox\"\n"
        ),
        (
            Some(9001),
            Some("Firefox".to_string()),
            Some("firefox".to_string())
        )
    );

    assert_eq!(
        parse_kdotool_window_fields("5150\n", "Konsole\n", "org.kde.konsole\n"),
        Some((
            5150,
            Some("Konsole".to_string()),
            Some("org.kde.konsole".to_string())
        ))
    );
    assert_eq!(parse_kdotool_window_fields("0", "x", "y"), None);

    let gnome_introspect = r#"({'win1': {'has-focus': <true>, 'pid': <uint32 8181>, 'title': <'Docs'>, 'app-id': <'org.gnome.Evince'>}},)"#;
    assert_eq!(
        parse_gnome_introspect_windows_dbus(gnome_introspect),
        Some((
            8181,
            Some("Docs".to_string()),
            Some("org.gnome.Evince".to_string())
        ))
    );

    let gnome_calls =
        r#"('[{"focus":true,"pid":6262,"title":"Files","wm_class":"org.gnome.Nautilus"}]',)"#;
    assert_eq!(
        parse_gnome_window_calls_list_dbus(gnome_calls),
        Some((
            6262,
            Some("Files".to_string()),
            Some("org.gnome.Nautilus".to_string())
        ))
    );

    assert!(has_xdg_desktop_portal_from_dbus(
        "['org.freedesktop.portal.Desktop']"
    ));
    assert!(!has_xdg_desktop_portal_from_dbus("['org.example.Other']"));

    assert_eq!(
        parse_macos_frontmost_osascript("1337\tcom.apple.Safari\tSafari\tStart Page\n"),
        Some((
            1337,
            Some("Start Page".to_string()),
            Some("com.apple.Safari".to_string())
        ))
    );

    let candidates = [
        MacosCgWindowCandidate {
            pid: 99,
            layer: 0,
            alpha: 0.0, // invisible overlay must be skipped
            onscreen: true,
            x: 0.0,
            y: 0.0,
            width: 500.0,
            height: 500.0,
            owner_name: Some("TransparentOverlay".to_string()),
            window_title: None,
        },
        MacosCgWindowCandidate {
            pid: 42,
            layer: 0,
            alpha: 1.0,
            onscreen: true,
            x: 10.0,
            y: 10.0,
            width: 400.0,
            height: 300.0,
            owner_name: Some("OwnBroomieWindow".to_string()),
            window_title: Some("Broomie".to_string()),
        },
        MacosCgWindowCandidate {
            pid: 200,
            layer: 0,
            alpha: 1.0,
            onscreen: true,
            x: 10.0,
            y: 10.0,
            width: 400.0,
            height: 300.0,
            owner_name: Some("TargetApp".to_string()),
            window_title: Some("Document".to_string()),
        },
    ];
    assert_eq!(
        select_macos_cgwindow_at_point(&candidates, 50.0, 50.0, 42),
        Some((200, Some("Document".to_string())))
    );
    assert_eq!(
        select_macos_cgwindow_at_point(&candidates[..2], 50.0, 50.0, 999),
        Some((42, Some("Broomie".to_string())))
    );
}
