use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use broomie_analyzer::startup::{
    parse_launch_agent_plist, parse_systemctl_unit_files, parse_systemd_user_unit,
};
use broomie_analyzer::uninstaller::{
    parse_brew_versions, parse_desktop_file, parse_dpkg_query, parse_flatpak_list,
    parse_macos_info_plist, parse_pacman_qi, parse_rpm_qa,
};
use broomie_analyzer::{
    AnalyzerError, AppRemnant, AppSource, DiskTreeNode, DuplicateReport, HygieneScanReport,
    InstalledApp, LargeOldFilter, RemnantKind, StartupBackend, StartupEntry, find_app_remnants,
    find_duplicates, find_empty_and_broken, find_large_old_files, list_startup_entries,
    scan_disk_tree, set_startup_enabled,
};
use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

#[allow(clippy::unwrap_used)]
fn write_bytes(path: &std::path::Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut f = File::create(path).unwrap();
    f.write_all(data).unwrap();
    f.sync_all().unwrap();
}

fn synthetic_profile(os: OsKind) -> PlatformProfile {
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

#[test]
fn disk_tree_aggregates_sorts_respects_max_depth_and_cancels() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // Create two subtrees: `big` (32 KiB) and `small` (4 KiB), plus root file (8 KiB).
    write_bytes(&root.join("big/nested/payload.bin"), &vec![b'A'; 32 * 1024]);
    write_bytes(&root.join("small/tiny.bin"), &vec![b'B'; 4 * 1024]);
    write_bytes(&root.join("mid.bin"), &vec![b'C'; 8 * 1024]);

    let cancel = CancellationToken::new();
    let full = scan_disk_tree(root, None, &cancel).unwrap();

    assert!(full.is_dir);
    assert_eq!(full.file_count, 3);
    assert_eq!(full.dir_count, 3); // big, big/nested, small
    assert_eq!(full.apparent_bytes, 44 * 1024);

    // Children must be sorted descending by size_bytes (and apparent_bytes tie-breaker).
    assert_eq!(full.children.len(), 3);
    assert_eq!(full.children[0].name, "big");
    assert_eq!(full.children[0].apparent_bytes, 32 * 1024);
    assert_eq!(full.children[0].children[0].name, "nested");
    assert_eq!(full.children[1].name, "mid.bin");
    assert_eq!(full.children[2].name, "small");

    // max_depth = Some(1): keeps immediate children, rolls up deeper totals.
    let depth1 = scan_disk_tree(root, Some(1), &cancel).unwrap();
    assert_eq!(depth1.file_count, 3);
    assert_eq!(depth1.dir_count, 3);
    assert_eq!(depth1.apparent_bytes, 44 * 1024);
    assert_eq!(depth1.children[0].name, "big");
    assert_eq!(depth1.children[0].apparent_bytes, 32 * 1024);
    assert_eq!(depth1.children[0].file_count, 1);
    assert_eq!(depth1.children[0].dir_count, 1);
    assert!(depth1.children[0].children.is_empty());

    // max_depth = Some(0): root only, totals intact.
    let depth0 = scan_disk_tree(root, Some(0), &cancel).unwrap();
    assert_eq!(depth0.apparent_bytes, 44 * 1024);
    assert_eq!(depth0.file_count, 3);
    assert!(depth0.children.is_empty());

    // Cancelled token returns Cancelled error.
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let err = scan_disk_tree(root, None, &cancelled).unwrap_err();
    assert!(matches!(err, AnalyzerError::Cancelled));
}

#[test]
fn large_old_files_filters_by_size_age_and_top() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    let old_big = root.join("old_big.bin");
    let old_huge = root.join("old_huge.bin");
    let new_huge = root.join("new_huge.bin");
    let old_small = root.join("old_small.bin");

    write_bytes(&old_big, &vec![1u8; 2000]);
    write_bytes(&old_huge, &vec![2u8; 5000]);
    write_bytes(&new_huge, &vec![3u8; 9000]);
    write_bytes(&old_small, &[4u8; 100]);

    let twenty_days_ago = SystemTime::now() - Duration::from_secs(20 * 86_400);
    File::options()
        .write(true)
        .open(&old_big)
        .unwrap()
        .set_modified(twenty_days_ago)
        .unwrap();
    File::options()
        .write(true)
        .open(&old_huge)
        .unwrap()
        .set_modified(twenty_days_ago)
        .unwrap();
    File::options()
        .write(true)
        .open(&old_small)
        .unwrap()
        .set_modified(twenty_days_ago)
        .unwrap();

    let cancel = CancellationToken::new();

    // Filter both size >= 1000 and age >= 10 days -> only old_huge and old_big.
    let old_matches = find_large_old_files(
        root,
        &LargeOldFilter {
            min_size_bytes: 1000,
            min_age_days: Some(10),
            top: 10,
        },
        &cancel,
    )
    .unwrap();
    assert_eq!(old_matches.len(), 2);
    assert_eq!(old_matches[0].path, old_huge);
    assert!(old_matches[0].age_days >= 19);
    assert_eq!(old_matches[1].path, old_big);

    // Filter size >= 1000, no age filter, top = 2 -> new_huge and old_huge.
    let top_matches = find_large_old_files(
        root,
        &LargeOldFilter {
            min_size_bytes: 1000,
            min_age_days: None,
            top: 2,
        },
        &cancel,
    )
    .unwrap();
    assert_eq!(top_matches.len(), 2);
    assert_eq!(top_matches[0].path, new_huge);
    assert_eq!(top_matches[1].path, old_huge);
}

#[test]
fn duplicates_two_phase_blake3_handles_prefix_collisions_and_min_size() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // True duplicates > 4 KiB (3 copies of 8192 bytes).
    let dup_payload = vec![0x5A; 8192];
    write_bytes(&root.join("a/dup1.bin"), &dup_payload);
    write_bytes(&root.join("b/dup2.bin"), &dup_payload);
    write_bytes(&root.join("c/dup3.bin"), &dup_payload);

    // Same size (8192) and identical 4 KiB prefix, but different byte at offset 5000!
    let mut prefix_collision_a = vec![0x77; 8192];
    let mut prefix_collision_b = vec![0x77; 8192];
    prefix_collision_a[5000] = 0x11;
    prefix_collision_b[5000] = 0x22;
    write_bytes(&root.join("coll_a.bin"), &prefix_collision_a);
    write_bytes(&root.join("coll_b.bin"), &prefix_collision_b);

    // Same size (8192), different prefix.
    write_bytes(&root.join("diff_prefix.bin"), &vec![0x99; 8192]);

    // Unique size file.
    write_bytes(&root.join("unique.bin"), &vec![0x33; 12_345]);

    // Small duplicate pair below min_size_bytes (500 bytes < 1024).
    write_bytes(&root.join("tiny1.bin"), &vec![0x44; 500]);
    write_bytes(&root.join("tiny2.bin"), &vec![0x44; 500]);

    // Symlink to dup1 should NOT be treated as a duplicate regular file.
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("a/dup1.bin"), root.join("dup_link.bin")).unwrap();

    let cancel = CancellationToken::new();
    let report = find_duplicates(root, 1024, &cancel).unwrap();

    assert_eq!(report.scanned_files, 9);
    assert_eq!(report.groups.len(), 1);

    let group = &report.groups[0];
    assert_eq!(group.file_size, 8192);
    assert_eq!(group.paths.len(), 3);
    assert_eq!(group.wasted_bytes, 8192 * 2);
    assert_eq!(report.total_wasted_bytes, 8192 * 2);
    assert_eq!(
        group.hash_hex,
        blake3::hash(&dup_payload).to_hex().to_string()
    );
}

#[test]
fn hygiene_scan_finds_empty_dirs_and_broken_symlinks_only() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    let empty_dir = root.join("empty_folder");
    let non_empty_dir = root.join("populated");
    fs::create_dir_all(&empty_dir).unwrap();
    fs::create_dir_all(&non_empty_dir).unwrap();
    let real_file = non_empty_dir.join("keep.txt");
    write_bytes(&real_file, b"hello");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&real_file, root.join("valid_link")).unwrap();
        std::os::unix::fs::symlink(root.join("does_not_exist"), root.join("broken_link")).unwrap();
    }

    let cancel = CancellationToken::new();
    let report = find_empty_and_broken(root, &cancel).unwrap();

    assert_eq!(report.empty_dirs, vec![empty_dir]);
    #[cfg(unix)]
    assert_eq!(report.broken_symlinks, vec![root.join("broken_link")]);
}

#[test]
fn app_remnants_detects_unmatched_and_filtered_remnants() {
    let tmp = tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    // Self config dir should never be reported.
    write_bytes(&paths.config_dir.join("config.toml"), b"idle_days = 14\n");

    // Installed app dirs should be skipped when app_filter is None.
    write_bytes(
        &tmp.path().join(".config/Firefox/profiles.ini"),
        b"[General]\n",
    );

    // Uninstalled orphan remnants across XDG, macOS Library, and Windows AppData.
    write_bytes(&tmp.path().join(".config/GhostApp/settings.json"), b"{}");
    write_bytes(
        &tmp.path().join(".cache/GhostApp/blob.bin"),
        &vec![7u8; 256],
    );
    write_bytes(
        &tmp.path().join(".local/share/GhostApp/state.db"),
        &[8u8; 128],
    );
    write_bytes(
        &tmp.path().join(".local/state/GhostApp/app.log"),
        b"log line\n",
    );
    write_bytes(
        &tmp.path()
            .join("Library/Application Support/MacOrphan/data.bin"),
        &[9u8; 64],
    );
    write_bytes(
        &tmp.path()
            .join("Library/LaunchAgents/com.example.macorphan.plist"),
        b"<plist/>",
    );
    write_bytes(
        &tmp.path().join("AppData/Roaming/WinOrphan/cfg.ini"),
        b"[main]\n",
    );

    let installed = vec![InstalledApp {
        name: "Firefox".to_string(),
        identifier: "org.mozilla.firefox".to_string(),
        version: Some("135.0".to_string()),
        install_path: None,
        estimated_size_bytes: None,
        source: AppSource::Pacman,
    }];

    let all_remnants = find_app_remnants(&paths, &installed, None).unwrap();
    assert!(!all_remnants.iter().any(|r| r.app_name == "broomie"));
    assert!(!all_remnants.iter().any(|r| r.app_name == "Firefox"));

    assert!(all_remnants.iter().any(|r| {
        r.app_name == "GhostApp" && r.kind == RemnantKind::Config && r.size_bytes == 2
    }));
    assert!(all_remnants.iter().any(|r| {
        r.app_name == "GhostApp" && r.kind == RemnantKind::Cache && r.size_bytes == 256
    }));
    assert!(all_remnants.iter().any(|r| {
        r.app_name == "GhostApp" && r.kind == RemnantKind::Data && r.size_bytes == 128
    }));
    assert!(
        all_remnants.iter().any(|r| {
            r.app_name == "GhostApp" && r.kind == RemnantKind::Log && r.size_bytes == 9
        })
    );
    assert!(all_remnants.iter().any(|r| {
        r.app_name == "MacOrphan" && r.kind == RemnantKind::Data && r.size_bytes == 64
    }));
    assert!(
        all_remnants.iter().any(|r| {
            r.app_name == "com.example.macorphan" && r.kind == RemnantKind::LaunchAgent
        })
    );
    assert!(
        all_remnants
            .iter()
            .any(|r| { r.app_name == "WinOrphan" && r.kind == RemnantKind::Config })
    );

    let filtered = find_app_remnants(&paths, &installed, Some("macorphan")).unwrap();
    assert_eq!(filtered.len(), 2);
}

#[test]
fn startup_entries_list_and_toggle_xdg_autostart_and_other_platforms() {
    let tmp = tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let autostart_dir = tmp.path().join(".config/autostart");
    fs::create_dir_all(&autostart_dir).unwrap();

    let desktop_path = autostart_dir.join("my-helper.desktop");
    write_bytes(
        &desktop_path,
        b"[Desktop Entry]\nType=Application\nName=My Helper\nExec=/usr/bin/my-helper --tray\n",
    );

    let disabled_path = autostart_dir.join("paused-app.desktop");
    write_bytes(
        &disabled_path,
        b"[Desktop Entry]\nType=Application\nName=Paused App\nExec=/usr/bin/paused\nHidden=true\n",
    );

    // Synthetic systemd user unit + wants symlink
    let systemd_dir = tmp.path().join(".config/systemd/user");
    let wants_dir = systemd_dir.join("default.target.wants");
    fs::create_dir_all(&wants_dir).unwrap();
    let unit_path = systemd_dir.join("sync-daemon.service");
    write_bytes(
        &unit_path,
        b"[Unit]\nDescription=Sync Daemon\n[Service]\nExecStart=/usr/bin/sync-daemon\n",
    );
    #[cfg(unix)]
    std::os::unix::fs::symlink(&unit_path, wants_dir.join("sync-daemon.service")).unwrap();

    let linux_profile = synthetic_profile(OsKind::Linux(LinuxDistro::Arch));
    let entries = list_startup_entries(&linux_profile, &paths).unwrap();

    let helper = entries.iter().find(|e| e.id == "my-helper").unwrap();
    assert!(helper.enabled);
    assert_eq!(helper.backend, StartupBackend::XdgAutostart);
    assert_eq!(helper.command, "/usr/bin/my-helper --tray");

    let paused = entries.iter().find(|e| e.id == "paused-app").unwrap();
    assert!(!paused.enabled);

    let unit = entries
        .iter()
        .find(|e| e.id == "sync-daemon.service")
        .unwrap();
    assert_eq!(unit.backend, StartupBackend::SystemdUser);
    #[cfg(unix)]
    assert!(unit.enabled);

    // Disable `my-helper`, verify file updated and re-listed as disabled.
    set_startup_enabled(helper, false).unwrap();
    let after_disable = list_startup_entries(&linux_profile, &paths).unwrap();
    let helper_disabled = after_disable.iter().find(|e| e.id == "my-helper").unwrap();
    assert!(!helper_disabled.enabled);

    // Re-enable `my-helper`, verify re-listed as enabled.
    set_startup_enabled(helper_disabled, true).unwrap();
    let after_enable = list_startup_entries(&linux_profile, &paths).unwrap();
    let helper_enabled = after_enable.iter().find(|e| e.id == "my-helper").unwrap();
    assert!(helper_enabled.enabled);

    // Synthetic macOS LaunchAgent listing.
    let plist_path = tmp
        .path()
        .join("Library/LaunchAgents/com.example.agent.plist");
    write_bytes(
        &plist_path,
        br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>Label</key><string>com.example.agent</string>
    <key>ProgramArguments</key><array><string>/usr/local/bin/agent</string><string>--daemon</string></array>
    <key>Disabled</key><false/>
</dict></plist>"#,
    );
    let mac_profile = synthetic_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let mac_entries = list_startup_entries(&mac_profile, &paths).unwrap();
    assert_eq!(mac_entries.len(), 1);
    assert_eq!(mac_entries[0].id, "com.example.agent");
    assert_eq!(mac_entries[0].command, "/usr/local/bin/agent --daemon");
    assert!(mac_entries[0].enabled);

    // Synthetic Windows Startup folder listing + toggle.
    let win_startup = tmp
        .path()
        .join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/clip.bat");
    write_bytes(&win_startup, b"@echo off\n");
    let win_profile = synthetic_profile(OsKind::Windows {
        build: "26100".to_string(),
    });
    let win_entries = list_startup_entries(&win_profile, &paths).unwrap();
    assert_eq!(win_entries.len(), 1);
    assert!(win_entries[0].enabled);
    set_startup_enabled(&win_entries[0], false).unwrap();
    let win_entries2 = list_startup_entries(&win_profile, &paths).unwrap();
    assert!(!win_entries2[0].enabled);
}

#[test]
fn pure_parsers_and_dto_serde_roundtrip() {
    let desktop = parse_desktop_file(
        "[Desktop Entry]\nType=Application\nName=Neovim\nExec=nvim %F\n",
        &PathBuf::from("/usr/share/applications/nvim.desktop"),
    )
    .unwrap();
    assert_eq!(desktop.name, "Neovim");
    assert_eq!(desktop.identifier, "nvim");

    let pacman = parse_pacman_qi(
        "Name            : ripgrep\nVersion         : 14.1.1-1\nInstalled Size  : 4.50 MiB\n\n",
    );
    assert_eq!(pacman.len(), 1);
    assert_eq!(pacman[0].source, AppSource::Pacman);
    assert_eq!(pacman[0].estimated_size_bytes, Some(4_718_592));

    let dpkg = parse_dpkg_query("curl\t8.5.0-2\t512\n");
    assert_eq!(dpkg.len(), 1);
    assert_eq!(dpkg[0].source, AppSource::Apt);
    assert_eq!(dpkg[0].estimated_size_bytes, Some(512 * 1024));

    let rpm = parse_rpm_qa("fd-find\t9.0.0-1.fc41\t2048000\n");
    assert_eq!(rpm.len(), 1);
    assert_eq!(rpm[0].source, AppSource::Dnf);
    assert_eq!(rpm[0].estimated_size_bytes, Some(2_048_000));

    let flatpak = parse_flatpak_list("Obsidian\tmd.obsidian.Obsidian\t1.7.7\n");
    assert_eq!(flatpak.len(), 1);
    assert_eq!(flatpak[0].source, AppSource::Flatpak);
    assert_eq!(flatpak[0].identifier, "md.obsidian.Obsidian");

    let brew = parse_brew_versions("bat 0.24.0\nraycast 1.88.0\n");
    assert_eq!(brew.len(), 2);
    assert_eq!(brew[0].source, AppSource::Brew);

    let plist = parse_macos_info_plist(
        "<dict><key>CFBundleDisplayName</key><string>Zed</string><key>CFBundleIdentifier</key><string>dev.zed.Zed</string><key>CFBundleShortVersionString</key><string>0.170.0</string></dict>",
        &PathBuf::from("/Applications/Zed.app"),
    )
    .unwrap();
    assert_eq!(plist.source, AppSource::MacAppBundle);
    assert_eq!(plist.identifier, "dev.zed.Zed");

    let unit = parse_systemd_user_unit(
        "[Unit]\nDescription=Broomie Radar\n[Service]\nExecStart=/usr/bin/broomie radar snapshot\n",
        &PathBuf::from("/tmp/broomie-radar.service"),
        true,
    )
    .unwrap();
    assert_eq!(unit.name, "Broomie Radar");

    let unit_files = parse_systemctl_unit_files(
        "pipewire.service enabled enabled\nfoo.service disabled enabled\n",
    );
    assert_eq!(unit_files.len(), 2);
    assert!(unit_files[0].enabled);
    assert!(!unit_files[1].enabled);

    let la = parse_launch_agent_plist(
        "<dict><key>Label</key><string>io.broomie.radar</string><key>Program</key><string>/usr/local/bin/broomie</string><key>Disabled</key><true/></dict>",
        &PathBuf::from("/tmp/io.broomie.radar.plist"),
    )
    .unwrap();
    assert!(!la.enabled);

    // Serde JSON roundtrip check on analyzer DTOs
    let node = DiskTreeNode {
        name: "root".into(),
        path: PathBuf::from("/tmp"),
        size_bytes: 512,
        apparent_bytes: 100,
        file_count: 1,
        dir_count: 0,
        is_dir: true,
        modified_at: None,
        children: Vec::new(),
    };
    let node_rt: DiskTreeNode =
        serde_json::from_str(&serde_json::to_string(&node).unwrap()).unwrap();
    assert_eq!(node_rt.name, "root");

    let dup_rt: DuplicateReport =
        serde_json::from_str(&serde_json::to_string(&DuplicateReport::default()).unwrap()).unwrap();
    assert_eq!(dup_rt.scanned_files, 0);

    let hyg_rt: HygieneScanReport =
        serde_json::from_str(&serde_json::to_string(&HygieneScanReport::default()).unwrap())
            .unwrap();
    assert!(hyg_rt.empty_dirs.is_empty());

    let rem = AppRemnant {
        app_name: "Ghost".into(),
        path: PathBuf::from("/tmp/ghost"),
        size_bytes: 42,
        kind: RemnantKind::Cache,
    };
    let rem_rt: AppRemnant = serde_json::from_str(&serde_json::to_string(&rem).unwrap()).unwrap();
    assert_eq!(rem_rt.kind, RemnantKind::Cache);

    let se = StartupEntry {
        id: "test".into(),
        name: "Test".into(),
        command: "/bin/true".into(),
        enabled: true,
        backend: StartupBackend::XdgAutostart,
        source_path: None,
    };
    let se_rt: StartupEntry = serde_json::from_str(&serde_json::to_string(&se).unwrap()).unwrap();
    assert_eq!(se_rt.backend, StartupBackend::XdgAutostart);
}

#[test]
fn hardlinks_are_not_double_counted_in_disk_tree_or_duplicates() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let orig = root.join("orig.bin");
    let link = root.join("hardlink.bin");
    write_bytes(&orig, &vec![0xAB; 8192]);
    fs::hard_link(&orig, &link).unwrap();

    let cancel = CancellationToken::new();
    let tree = scan_disk_tree(root, None, &cancel).unwrap();
    assert_eq!(tree.apparent_bytes, 8192);
    assert_eq!(tree.file_count, 1);

    let dupes = find_duplicates(root, 1, &cancel).unwrap();
    assert!(
        dupes.groups.is_empty(),
        "hardlinks to same inode must not be reported as duplicates: {dupes:?}"
    );
    assert_eq!(dupes.total_wasted_bytes, 0);
}

#[test]
fn uninstaller_short_app_filter_avoids_substring_false_positives() {
    let tmp = tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    write_bytes(&tmp.path().join(".config/google-chrome/Default"), b"x");
    write_bytes(&tmp.path().join(".config/godot/editor.cfg"), b"x");
    write_bytes(&tmp.path().join(".config/opencode/cfg.json"), b"x");
    write_bytes(&tmp.path().join(".config/go-telemetry/id"), b"x");

    let go_remnants = find_app_remnants(&paths, &[], Some("go")).unwrap();
    assert!(go_remnants.iter().any(|r| r.app_name == "go-telemetry"));
    assert!(!go_remnants.iter().any(|r| r.app_name == "google-chrome"));
    assert!(!go_remnants.iter().any(|r| r.app_name == "godot"));

    let code_remnants = find_app_remnants(&paths, &[], Some("code")).unwrap();
    assert!(!code_remnants.iter().any(|r| r.app_name == "opencode"));
}

#[cfg(unix)]
#[test]
fn disk_tree_follows_symlinked_root_dir_and_systemd_skips_masked_devnull() {
    let tmp = tempdir().unwrap();
    let real_dir = tmp.path().join("real");
    write_bytes(&real_dir.join("data.bin"), &vec![1u8; 4096]);
    let sym_root = tmp.path().join("sym_root");
    std::os::unix::fs::symlink(&real_dir, &sym_root).unwrap();

    let cancel = CancellationToken::new();
    let tree = scan_disk_tree(&sym_root, None, &cancel).unwrap();
    assert!(tree.is_dir);
    assert_eq!(tree.apparent_bytes, 4096);
    assert_eq!(tree.file_count, 1);

    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let systemd_dir = tmp.path().join(".config/systemd/user");
    fs::create_dir_all(&systemd_dir).unwrap();
    std::os::unix::fs::symlink("/dev/null", systemd_dir.join("masked.service")).unwrap();
    let profile = synthetic_profile(OsKind::Linux(LinuxDistro::Arch));
    let entries = list_startup_entries(&profile, &paths).unwrap();
    assert!(!entries.iter().any(|e| e.id == "masked.service"));
}
