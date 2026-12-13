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
    AnalyzerError, ApfsCloneInfo, ApfsCloneTracker, AppRemnant, AppSource, ConfigReference,
    DiskTreeNode, DuplicateReport, HiddenSpaceInsight, HygieneScanReport, InstalledApp,
    LargeOldFilter, MAX_IPC_DISK_TREE_NODES, RemnantKind, StartupBackend, StartupEntry,
    collect_hidden_space_insights, compact_disk_tree_for_ipc, count_disk_tree_nodes,
    find_app_remnants, find_duplicates, find_empty_and_broken, find_large_old_files,
    is_system_scoped_path, list_startup_entries, matches_bundle_id_dot_boundary,
    official_uninstaller_warning, parse_lsbom_paths, scan_config_references, scan_disk_tree,
    scan_disk_tree_with_progress, set_startup_enabled,
};
use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

mod common;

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

    let scan_root = common::fixture_scan_root(root).unwrap();
    let root = scan_root.as_ref();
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
            include_cloud_placeholders: false,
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
            include_cloud_placeholders: false,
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
        installed_at: None,
        source: AppSource::Pacman,
        icon_path: None,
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

#[cfg(unix)]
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

#[test]
fn group_containers_and_macos_remnants_enforce_strict_dot_boundary() {
    // Unit boundary assertions
    assert!(matches_bundle_id_dot_boundary("com.foo.bar", "com.foo.bar"));
    assert!(matches_bundle_id_dot_boundary(
        "group.com.foo.bar",
        "com.foo.bar"
    ));
    assert!(matches_bundle_id_dot_boundary(
        "UBF8T346G9.com.foo.bar",
        "com.foo.bar"
    ));
    assert!(matches_bundle_id_dot_boundary(
        "group.com.foo.bar.shared",
        "com.foo.bar"
    ));
    assert!(matches_bundle_id_dot_boundary(
        "com.foo.bar.savedState",
        "com.foo.bar"
    ));
    assert!(!matches_bundle_id_dot_boundary(
        "com.foo.barbaz",
        "com.foo.bar"
    ));
    assert!(!matches_bundle_id_dot_boundary(
        "group.com.foo.barbaz",
        "com.foo.bar"
    ));
    assert!(!matches_bundle_id_dot_boundary(
        "mycom.foo.bar",
        "com.foo.bar"
    ));
    assert!(!matches_bundle_id_dot_boundary("com.foo", "com.foo.bar"));

    let tmp = tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    // Matching installed com.foo.bar in Group Containers -> must be skipped when app_filter is None.
    write_bytes(
        &tmp.path()
            .join("Library/Group Containers/group.com.foo.bar/db.sqlite"),
        b"installed",
    );
    // Similar-prefix sibling/unrelated app com.foo.barbaz -> MUST NOT match com.foo.bar!
    write_bytes(
        &tmp.path()
            .join("Library/Group Containers/group.com.foo.barbaz/db.sqlite"),
        b"orphan",
    );
    // Expanded macOS remnant locations
    write_bytes(
        &tmp.path()
            .join("Library/Containers/com.orphan.app/Data/state.bin"),
        b"1234",
    );
    write_bytes(
        &tmp.path().join("Library/WebKit/com.orphan.app/WebsiteData"),
        b"1234",
    );
    write_bytes(
        &tmp.path()
            .join("Library/HTTPStorages/com.orphan.app.binarycookies"),
        b"1234",
    );
    write_bytes(
        &tmp.path()
            .join("Library/Saved Application State/com.orphan.app.savedState/data.plist"),
        b"1234",
    );
    write_bytes(
        &tmp.path()
            .join("Library/Application Scripts/com.orphan.app/run.scpt"),
        b"1234",
    );
    write_bytes(
        &tmp.path()
            .join("Library/Preferences/ByHost/com.orphan.app.A1B2C3D4.plist"),
        b"1234",
    );

    let installed = vec![InstalledApp {
        name: "FooBar".to_string(),
        identifier: "com.foo.bar".to_string(),
        version: Some("1.0".to_string()),
        install_path: None,
        estimated_size_bytes: None,
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    }];

    // Unmatched scan: group.com.foo.bar is protected, group.com.foo.barbaz + com.orphan.app are surfaced.
    let unmatched = find_app_remnants(&paths, &installed, None).unwrap();
    assert!(
        !unmatched
            .iter()
            .any(|r| r.path.ends_with("group.com.foo.bar"))
    );
    assert!(
        unmatched
            .iter()
            .any(|r| r.path.ends_with("group.com.foo.barbaz"))
    );
    let norm_path = |p: &std::path::Path| p.to_string_lossy().replace('\\', "/");
    assert!(unmatched.iter().any(|r| {
        norm_path(&r.path).contains("Library/Containers/") && r.path.ends_with("com.orphan.app")
    }));
    assert!(
        unmatched
            .iter()
            .any(|r| norm_path(&r.path).contains("Library/WebKit/"))
    );
    assert!(
        unmatched
            .iter()
            .any(|r| norm_path(&r.path).contains("Library/HTTPStorages/"))
    );
    assert!(
        unmatched
            .iter()
            .any(|r| norm_path(&r.path).contains("Library/Saved Application State/"))
    );
    assert!(
        unmatched
            .iter()
            .any(|r| norm_path(&r.path).contains("Library/Application Scripts/"))
    );
    assert!(
        unmatched
            .iter()
            .any(|r| norm_path(&r.path).contains("Library/Preferences/ByHost/"))
    );

    // Filtered scan for com.foo.bar: matches group.com.foo.bar ONLY, never group.com.foo.barbaz!
    let filtered = find_app_remnants(&paths, &[], Some("com.foo.bar")).unwrap();
    assert!(
        filtered
            .iter()
            .any(|r| r.path.ends_with("group.com.foo.bar"))
    );
    assert!(
        !filtered
            .iter()
            .any(|r| r.path.ends_with("group.com.foo.barbaz"))
    );
}

#[test]
fn sibling_bundle_id_and_channel_protection_guards_shared_remnants() {
    let tmp = tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    // Shared remnants + channel-specific remnants for `AcmeNote` and `AcmeNote Beta`
    write_bytes(
        &tmp.path()
            .join("Library/Application Support/AcmeNote/shared.db"),
        b"keep",
    );
    write_bytes(
        &tmp.path()
            .join("Library/Application Support/AcmeNote Beta/beta.db"),
        b"beta",
    );
    write_bytes(
        &tmp.path()
            .join("Library/Group Containers/group.com.acme.note/shared.dat"),
        b"keep",
    );
    write_bytes(
        &tmp.path()
            .join("Library/Group Containers/group.com.acme.note.beta/beta.dat"),
        b"beta",
    );
    write_bytes(
        &tmp.path().join("Library/Preferences/com.acme.note.plist"),
        b"keep",
    );
    write_bytes(
        &tmp.path()
            .join("Library/Preferences/com.acme.note.beta.plist"),
        b"beta",
    );

    // `AcmeNote` is still installed while `AcmeNote Beta` is being uninstalled.
    let installed = vec![
        InstalledApp {
            name: "AcmeNote".to_string(),
            identifier: "com.acme.note".to_string(),
            version: Some("2.0".to_string()),
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::MacAppBundle,
            icon_path: None,
        },
        InstalledApp {
            name: "AcmeNote Beta".to_string(),
            identifier: "com.acme.note.beta".to_string(),
            version: Some("2.1-beta".to_string()),
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::MacAppBundle,
            icon_path: None,
        },
    ];

    // Filtering by bundle ID `com.acme.note.beta` must keep beta-specific remnants
    // and EXCLUDE shared `com.acme.note` / `group.com.acme.note`!
    let by_bundle = find_app_remnants(&paths, &installed, Some("com.acme.note.beta")).unwrap();
    assert!(
        by_bundle
            .iter()
            .any(|r| r.path.ends_with("group.com.acme.note.beta"))
    );
    assert!(
        by_bundle
            .iter()
            .any(|r| r.path.ends_with("com.acme.note.beta.plist"))
    );
    assert!(
        !by_bundle
            .iter()
            .any(|r| r.path.ends_with("group.com.acme.note"))
    );
    assert!(
        !by_bundle
            .iter()
            .any(|r| r.path.ends_with("com.acme.note.plist"))
    );

    // Filtering by name `AcmeNote Beta` must keep `AcmeNote Beta` and exclude shared `AcmeNote`.
    let by_name = find_app_remnants(&paths, &installed, Some("AcmeNote Beta")).unwrap();
    assert!(by_name.iter().any(|r| r.path.ends_with("AcmeNote Beta")));
    assert!(!by_name.iter().any(|r| r.path.ends_with("AcmeNote")));

    // Reverse check: `Firefox Nightly` is installed while `Firefox` is targeted by name `Firefox`.
    // Must NOT include `Firefox Nightly` remnants!
    write_bytes(
        &tmp.path()
            .join("Library/Application Support/Firefox/profiles.ini"),
        b"ff",
    );
    write_bytes(
        &tmp.path()
            .join("Library/Application Support/Firefox Nightly/profiles.ini"),
        b"ffn",
    );
    let ff_installed = vec![InstalledApp {
        name: "Firefox Nightly".to_string(),
        identifier: "org.mozilla.nightly".to_string(),
        version: None,
        install_path: None,
        estimated_size_bytes: None,
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    }];
    let ff_remnants = find_app_remnants(&paths, &ff_installed, Some("Firefox")).unwrap();
    assert!(ff_remnants.iter().any(|r| r.path.ends_with("Firefox")));
    assert!(
        !ff_remnants
            .iter()
            .any(|r| r.path.ends_with("Firefox Nightly"))
    );
}

#[test]
fn official_uninstaller_warning_flags_edr_mdm_and_ignores_normal_apps() {
    assert!(official_uninstaller_warning("CrowdStrike Falcon", None).is_some());
    assert!(official_uninstaller_warning("Falcon", Some("com.crowdstrike.falcon.App")).is_some());
    assert!(
        official_uninstaller_warning("SentinelOne", Some("com.sentinelone.sentinel-agent"))
            .is_some()
    );
    assert!(official_uninstaller_warning("Jamf Connect", Some("com.jamf.connect")).is_some());
    assert!(official_uninstaller_warning("ESET Endpoint Security", None).is_some());
    assert!(
        official_uninstaller_warning("GlobalProtect", Some("com.paloaltonetworks.GlobalProtect"))
            .is_some()
    );
    assert!(official_uninstaller_warning("Cisco Secure Client", None).is_some());
    assert!(official_uninstaller_warning("Malwarebytes", None).is_some());
    assert!(official_uninstaller_warning("Little Snitch", Some("at.obdev.littlesnitch")).is_some());

    // Normal apps and word-boundary lookalikes must return None.
    assert!(official_uninstaller_warning("Firefox", Some("org.mozilla.firefox")).is_none());
    assert!(official_uninstaller_warning("VLC", Some("org.videolan.vlc")).is_none());
    assert!(official_uninstaller_warning("Preset Studio", Some("com.example.preset")).is_none());
    assert!(official_uninstaller_warning("Reset Tool", Some("com.example.reset")).is_none());

    let edr_app = InstalledApp {
        name: "CrowdStrike Falcon".to_string(),
        identifier: "com.crowdstrike.falcon".to_string(),
        version: None,
        install_path: None,
        estimated_size_bytes: None,
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    assert!(edr_app.official_uninstaller_warning().is_some());
}

#[test]
fn scan_config_references_detects_tokens_without_exposing_secrets() {
    let tmp = tempdir().unwrap();
    let home = tmp.path();

    let secret_val = "sk-live-super-secret-value-DO-NOT-LEAK";
    write_bytes(
        &home.join(".zshrc"),
        format!(
            "# shell config\nexport FOO_API_KEY=\"{secret_val}\"\nexport PATH=\"/Applications/GhostApp.app/Contents/MacOS:$PATH\"\nalias google=echo\n"
        )
        .as_bytes(),
    );
    write_bytes(
        &home.join(".claude/settings.json"),
        format!(
            "{{\n  \"mcpServers\": {{\n    \"ghost\": {{\n      \"command\": \"/usr/local/bin/ghostapp-mcp\",\n      \"env\": {{ \"TOKEN\": \"{secret_val}\" }}\n    }}\n  }}\n}}\n"
        )
        .as_bytes(),
    );
    write_bytes(
        &home.join(".codex/config.toml"),
        b"[mcp_servers.oldtool]\ncommand = \"com.example.ghostapp\"\n",
    );

    let tokens = vec![
        "GhostApp".to_string(),
        "com.example.ghostapp".to_string(),
        "go".to_string(),
    ];
    let refs: Vec<ConfigReference> = scan_config_references(home, &tokens);

    // Must detect line 3 in .zshrc, line 4 in .claude/settings.json, line 2 in .codex/config.toml.
    assert!(refs.iter().any(|r| {
        r.file == home.join(".zshrc") && r.line == 3 && r.matched_token == "GhostApp"
    }));
    assert!(refs.iter().any(|r| {
        r.file == home.join(".claude/settings.json") && r.line == 4 && r.matched_token == "GhostApp"
    }));
    assert!(refs.iter().any(|r| {
        r.file == home.join(".codex/config.toml")
            && r.line == 2
            && r.matched_token == "com.example.ghostapp"
    }));
    // "go" must NOT match "google" on line 4 of .zshrc.
    assert!(!refs.iter().any(|r| r.matched_token == "go"));

    // Verify serialized output never contains raw secrets or line content.
    let json = serde_json::to_string(&refs).unwrap();
    assert!(!json.contains(secret_val));
    assert!(!json.contains("FOO_API_KEY"));

    // Verify bounded 512 KiB read: content past 512 KiB is not scanned.
    let mut huge = vec![b' '; 520 * 1024];
    huge.extend_from_slice(b"\nexport PATH=\"/opt/BeyondLimitApp/bin:$PATH\"\n");
    write_bytes(&home.join(".bashrc"), &huge);
    let huge_refs = scan_config_references(home, &["BeyondLimitApp".to_string()]);
    assert!(huge_refs.is_empty());
}

#[test]
fn hidden_space_insights_surfaces_heavy_dirs_and_old_downloads() {
    let tmp = tempdir().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    // Old vs recent downloads
    let old_dl = tmp.path().join("Downloads/old-iso.img");
    let new_dl = tmp.path().join("Downloads/fresh.zip");
    write_bytes(&old_dl, &vec![1u8; 8192]);
    write_bytes(&new_dl, &vec![2u8; 16384]);
    let old_time = SystemTime::now() - Duration::from_secs(120 * 86_400);
    File::options()
        .write(true)
        .open(&old_dl)
        .unwrap()
        .set_modified(old_time)
        .unwrap();

    // Mock heavy directories
    write_bytes(
        &tmp.path()
            .join("Library/Developer/Xcode/DerivedData/MyApp/build.o"),
        &vec![3u8; 8192],
    );
    write_bytes(
        &tmp.path()
            .join("Library/Application Support/MobileSync/Backup/device1/Manifest.db"),
        &vec![4u8; 4096],
    );
    write_bytes(&tmp.path().join("OrbStack/data/disk.img"), &vec![5u8; 4096]);
    write_bytes(
        &tmp.path().join(".local/share/Steam/steamapps/game.pak"),
        &vec![6u8; 4096],
    );
    write_bytes(
        &tmp.path()
            .join(".local/share/mise/installs/node/22/bin/node"),
        &vec![7u8; 4096],
    );

    let insights: Vec<HiddenSpaceInsight> = collect_hidden_space_insights(&paths);
    assert!(insights.iter().any(|i| i.id == "old_downloads_90d"));
    assert!(insights.iter().any(|i| i.id == "xcode_derived_data"));
    assert!(insights.iter().any(|i| i.id == "ios_backups"));
    assert!(insights.iter().any(|i| i.id == "orbstack_data"));
    assert!(insights.iter().any(|i| i.id == "steam_library"));
    assert!(insights.iter().any(|i| i.id == "mise_installs"));
    for insight in &insights {
        assert!(insight.size_bytes > 0);
        assert!(!insight.hint.is_empty());
    }
    // Sorted descending by size_bytes
    for pair in insights.windows(2) {
        assert!(pair[0].size_bytes >= pair[1].size_bytes);
    }
}

#[test]
fn system_scoped_paths_lsbom_parser_and_apfs_clone_tracker() {
    assert!(is_system_scoped_path(&PathBuf::from(
        "/Library/LaunchDaemons/com.vendor.daemon.plist"
    )));
    assert!(is_system_scoped_path(&PathBuf::from(
        "/Library/PrivilegedHelperTools/com.vendor.helper"
    )));
    assert!(!is_system_scoped_path(&PathBuf::from(
        "/Users/alice/Library/LaunchAgents/com.vendor.agent.plist"
    )));

    let rem = AppRemnant {
        app_name: "[system] com.vendor.helper".to_string(),
        path: PathBuf::from("/Library/PrivilegedHelperTools/com.vendor.helper"),
        size_bytes: 1024,
        kind: RemnantKind::Data,
    };
    assert!(rem.is_system_scoped());

    let bom_out =
        ".\n./Applications/Foo.app\n./Library/LaunchDaemons/com.foo.plist\n./bad/../escape\n";
    let parsed = parse_lsbom_paths(bom_out, 10);
    assert_eq!(
        parsed,
        vec![
            PathBuf::from("/Applications/Foo.app"),
            PathBuf::from("/Library/LaunchDaemons/com.foo.plist"),
        ]
    );

    let mut tracker = ApfsCloneTracker::new();
    let clone = ApfsCloneInfo {
        clone_id: 42,
        shares_all_blocks: true,
    };
    assert!(!tracker.is_duplicate_full_clone(1, clone));
    assert!(tracker.is_duplicate_full_clone(1, clone));
    // Different device does not collide
    assert!(!tracker.is_duplicate_full_clone(2, clone));
    // Partial clone (EF_SHARES_ALL_BLOCKS unset) is never suppressed
    assert!(!tracker.is_duplicate_full_clone(
        1,
        ApfsCloneInfo {
            clone_id: 42,
            shares_all_blocks: false,
        }
    ));
}

#[test]
fn config_reference_scan_and_xdg_toggle_handle_utf8_sections_and_startup_approved() {
    use broomie_analyzer::startup::{
        parse_startup_approved_enabled, parse_xdg_autostart_desktop, startup_approved_binary_value,
        update_xdg_desktop_enabled,
    };

    // 1. UTF-8 boundary regression for scan_config_references (previously panicked on `start + 1`).
    let tmp = tempdir().unwrap();
    write_bytes(
        &tmp.path().join(".zshrc"),
        "# Café tool config\nexport PATH=\"$HOME/aé:$PATH\"\nalias é='echo ok'\n".as_bytes(),
    );
    let refs = scan_config_references(
        tmp.path(),
        &["é".to_string(), "café".to_string(), "日本語".to_string()],
    );
    assert!(
        refs.iter()
            .any(|r| r.matched_token == "café" && r.line == 1)
    );
    assert!(refs.iter().any(|r| r.matched_token == "é" && r.line == 3));

    // 2. XDG .desktop toggling preserves [Desktop Action ...] sections, comments, and handles
    //    both Hidden= and X-GNOME-Autostart-enabled= cleanly.
    let desktop_with_action = "\
# Comment preserved
[Desktop Entry]
Type=Application
Name=MyApp
Exec=/usr/bin/myapp --bg
X-GNOME-Autostart-enabled=true

[Desktop Action Settings]
Name=Open Settings
Hidden=false
Exec=/usr/bin/myapp --settings
";
    let disabled = update_xdg_desktop_enabled(desktop_with_action, false);
    assert!(disabled.contains("# Comment preserved"));
    assert!(disabled.contains("X-GNOME-Autostart-enabled=false"));
    assert!(disabled.contains("[Desktop Action Settings]\nName=Open Settings\nHidden=false"));
    let parsed_disabled =
        parse_xdg_autostart_desktop(&disabled, PathBuf::from("/tmp/myapp.desktop").as_path())
            .unwrap();
    assert!(!parsed_disabled.enabled);

    let re_enabled = update_xdg_desktop_enabled(&disabled, true);
    assert!(re_enabled.contains("X-GNOME-Autostart-enabled=true"));
    let parsed_enabled =
        parse_xdg_autostart_desktop(&re_enabled, PathBuf::from("/tmp/myapp.desktop").as_path())
            .unwrap();
    assert!(parsed_enabled.enabled);

    // 3. Windows StartupApproved binary value roundtrip.
    assert_eq!(
        parse_startup_approved_enabled(&startup_approved_binary_value(true)),
        Some(true)
    );
    assert_eq!(
        parse_startup_approved_enabled(&startup_approved_binary_value(false)),
        Some(false)
    );
}

#[test]
fn disk_tree_arena_reconstructs_paths_deep_rollups_and_mft_max_depth() {
    use broomie_analyzer::disk_tree::build_disk_tree_from_mft_records_with_max_depth;
    use broomie_analyzer::{MftRecordEntry, build_disk_tree_from_mft_records};

    let tmp = tempdir().unwrap();
    let root = tmp.path();

    fs::create_dir_all(root.join("a/b/c")).unwrap();
    fs::write(root.join("a/b/c/deep1.bin"), [1u8; 4096]).unwrap();
    fs::write(root.join("a/b/other.bin"), [2u8; 2048]).unwrap();
    fs::write(root.join("a/mid.bin"), [3u8; 1024]).unwrap();
    fs::write(root.join("top.bin"), [4u8; 512]).unwrap();

    let scan_root = common::fixture_scan_root(root).unwrap();
    let root = scan_root.as_ref();
    let cancel = CancellationToken::new();
    let full = scan_disk_tree(root, None, &cancel).unwrap();
    assert_eq!(full.path, root);
    assert_eq!(full.apparent_bytes, 7680);
    assert_eq!(full.file_count, 4);
    assert_eq!(full.dir_count, 3); // a, a/b, a/b/c

    let node_a = full.children.iter().find(|c| c.name == "a").unwrap();
    assert_eq!(node_a.path, root.join("a"));
    let node_b = node_a.children.iter().find(|c| c.name == "b").unwrap();
    assert_eq!(node_b.path, root.join("a").join("b"));
    let node_c = node_b.children.iter().find(|c| c.name == "c").unwrap();
    assert_eq!(node_c.path, root.join("a").join("b").join("c"));
    assert_eq!(
        node_c.children[0].path,
        root.join("a").join("b").join("c").join("deep1.bin")
    );

    for depth_limit in [0, 1, 2] {
        let capped = scan_disk_tree(root, Some(depth_limit), &cancel).unwrap();
        assert_eq!(capped.apparent_bytes, full.apparent_bytes);
        assert_eq!(capped.size_bytes, full.size_bytes);
        assert_eq!(capped.file_count, full.file_count);
        assert_eq!(capped.dir_count, full.dir_count);
        assert_eq!(max_tree_depth(&capped, 0), depth_limit);
    }

    let records = vec![
        MftRecordEntry {
            file_ref_number: 5,
            parent_file_ref_number: 5,
            name: "C:\\".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
        MftRecordEntry {
            file_ref_number: 10,
            parent_file_ref_number: 5,
            name: "a".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
        MftRecordEntry {
            file_ref_number: 11,
            parent_file_ref_number: 10,
            name: "b".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
        MftRecordEntry {
            file_ref_number: 12,
            parent_file_ref_number: 11,
            name: "deep.bin".to_string(),
            size_bytes: 3000,
            is_dir: false,
        },
        MftRecordEntry {
            file_ref_number: 13,
            parent_file_ref_number: 5,
            name: "top.bin".to_string(),
            size_bytes: 500,
            is_dir: false,
        },
    ];
    let mft_full =
        build_disk_tree_from_mft_records(PathBuf::from("/mnt/c").as_path(), 5, &records).unwrap();
    let mft_d1 = build_disk_tree_from_mft_records_with_max_depth(
        PathBuf::from("/mnt/c").as_path(),
        5,
        &records,
        Some(1),
    )
    .unwrap();
    assert_eq!(mft_d1.size_bytes, mft_full.size_bytes);
    assert_eq!(mft_d1.file_count, mft_full.file_count);
    assert_eq!(mft_d1.dir_count, mft_full.dir_count);
    assert_eq!(mft_d1.children[0].name, "a");
    assert_eq!(mft_d1.children[0].size_bytes, 3000);
    assert!(mft_d1.children[0].children.is_empty());

    let mft_d0 = build_disk_tree_from_mft_records_with_max_depth(
        PathBuf::from("/mnt/c").as_path(),
        5,
        &records,
        Some(0),
    )
    .unwrap();
    assert_eq!(mft_d0.size_bytes, 3500);
    assert_eq!(mft_d0.file_count, 2);
    assert_eq!(mft_d0.dir_count, 2);
    assert!(mft_d0.children.is_empty());
}

#[test]
fn find_large_old_files_bounded_heap_returns_exact_top_n_with_tie_breaks() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    for i in 1..=15usize {
        write_bytes(&root.join(format!("f_{i:02}.bin")), &vec![0u8; i * 1000]);
    }
    // Same size tie-break: path ascending (`tie_a.bin` before `tie_b.bin`).
    write_bytes(&root.join("tie_b.bin"), &vec![0u8; 20_000]);
    write_bytes(&root.join("tie_a.bin"), &vec![0u8; 20_000]);

    let cancel = CancellationToken::new();
    let zero = find_large_old_files(
        root,
        &LargeOldFilter {
            min_size_bytes: 1000,
            min_age_days: None,
            top: 0,
            include_cloud_placeholders: false,
        },
        &cancel,
    )
    .unwrap();
    assert!(zero.is_empty());

    let top4 = find_large_old_files(
        root,
        &LargeOldFilter {
            min_size_bytes: 1000,
            min_age_days: None,
            top: 4,
            include_cloud_placeholders: false,
        },
        &cancel,
    )
    .unwrap();
    assert_eq!(top4.len(), 4);
    assert_eq!(top4[0].path, root.join("tie_a.bin"));
    assert_eq!(top4[1].path, root.join("tie_b.bin"));
    assert_eq!(top4[2].path, root.join("f_15.bin"));
    assert_eq!(top4[3].path, root.join("f_14.bin"));
}

fn max_tree_depth(node: &DiskTreeNode, depth: usize) -> usize {
    node.children
        .iter()
        .map(|child| max_tree_depth(child, depth + 1))
        .max()
        .unwrap_or(depth)
}

#[test]
fn parallel_scan_large_nested_tree_verifies_exact_totals_hardlinks_rollup_and_progress() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // Build 210 directories across depths 1..=5 totaling 2,500 distinct files.
    let payload = vec![b'x'; 512];
    let mut expected_files = 0u64;
    let mut expected_dirs = 0u64;
    let mut expected_apparent = 0u64;

    for top in 0..10usize {
        let top_dir = root.join(format!("bucket_{top:02}"));
        fs::create_dir_all(&top_dir).unwrap();
        expected_dirs += 1;

        for mid in 0..5usize {
            let mid_dir = top_dir.join(format!("sub_{mid:02}"));
            let deep_dir = mid_dir.join("lvl3").join("lvl4").join("lvl5");
            fs::create_dir_all(&deep_dir).unwrap();
            // `mid_dir`, `lvl3`, `lvl4`, `lvl5` = 4 directories per mid branch
            expected_dirs += 4;

            for idx in 0..25usize {
                let path = mid_dir.join(format!("m_{idx:02}.dat"));
                fs::write(&path, &payload).unwrap();
                expected_files += 1;
                expected_apparent += payload.len() as u64;
            }
            for idx in 0..25usize {
                let path = deep_dir.join(format!("d_{idx:02}.dat"));
                fs::write(&path, &payload).unwrap();
                expected_files += 1;
                expected_apparent += payload.len() as u64;
            }
        }
    }

    // On Unix, add a hardlink pair with one link below the depth cap, in a different
    // branch from the kept link. Physical and apparent size must be counted once.
    let hl_orig = root.join("bucket_00/sub_00/shared_hl.bin");
    let hl_payload = vec![b'h'; 4096];
    fs::write(&hl_orig, &hl_payload).unwrap();
    #[cfg(unix)]
    {
        let hl_alias = root.join("bucket_01/sub_00/lvl3/lvl4/shared_hl_alias.bin");
        fs::hard_link(&hl_orig, &hl_alias).unwrap();
    }
    expected_files += 1;
    expected_apparent += hl_payload.len() as u64;

    // Symlink loop must be skipped safely without infinite recursion or regular-file counting.
    #[cfg(unix)]
    {
        let loop_link = root.join("bucket_00/sub_00/loop_back");
        std::os::unix::fs::symlink(root, &loop_link).unwrap();
    }

    let scan_root = common::fixture_scan_root(root).unwrap();
    let root = scan_root.as_ref();
    let cancel = CancellationToken::new();
    let t_full = std::time::Instant::now();
    let full = scan_disk_tree(root, None, &cancel).unwrap();
    let elapsed_full = t_full.elapsed();

    let progress_calls = std::sync::atomic::AtomicUsize::new(0);
    let t_capped = std::time::Instant::now();
    let (capped, cloud_stats) = scan_disk_tree_with_progress(
        root,
        Some(3),
        &cancel,
        Some(&|_prog| {
            progress_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }),
    )
    .unwrap();
    let elapsed_capped = t_capped.elapsed();
    let progress_calls = progress_calls.load(std::sync::atomic::Ordering::Relaxed);

    eprintln!(
        "parallel_scan benchmark: files={} dirs={} full_ms={:.2} capped_ms={:.2} prog_events={}",
        full.file_count,
        full.dir_count,
        elapsed_full.as_secs_f64() * 1000.0,
        elapsed_capped.as_secs_f64() * 1000.0,
        progress_calls,
    );

    assert_eq!(full.file_count, expected_files);
    assert_eq!(full.dir_count, expected_dirs);
    assert_eq!(full.apparent_bytes, expected_apparent);

    // Depth-capped tree must roll deeper stats up accurately while bounding node depth.
    assert_eq!(capped.file_count, full.file_count);
    assert_eq!(capped.dir_count, full.dir_count);
    assert_eq!(capped.apparent_bytes, full.apparent_bytes);
    assert_eq!(capped.size_bytes, full.size_bytes);
    assert_eq!(max_tree_depth(&full, 0), 6);
    assert_eq!(max_tree_depth(&capped, 0), 3);
    assert_eq!(cloud_stats.placeholder_files, 0);
    // This fixture is below the 4,096-file progress floor, regardless of wall time.
    assert_eq!(progress_calls, 0);
    let max_scan_time = if cfg!(all(windows, debug_assertions)) {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(10)
    };
    assert!(
        elapsed_full < max_scan_time,
        "elapsed_full={elapsed_full:?}"
    );
    assert!(
        elapsed_capped < max_scan_time,
        "elapsed_capped={elapsed_capped:?}"
    );
}

#[test]
fn compact_disk_tree_for_ipc_bounds_huge_trees_and_preserves_exact_totals() {
    fn mk_file(path: &str, sz: u64) -> DiskTreeNode {
        DiskTreeNode {
            name: path.rsplit('/').next().unwrap_or(path).to_string(),
            path: PathBuf::from(path),
            size_bytes: sz,
            apparent_bytes: sz.saturating_add(13),
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: None,
            children: Vec::new(),
        }
    }

    fn mk_dir(path: &str, children: Vec<DiskTreeNode>) -> DiskTreeNode {
        let mut size_bytes = 0u64;
        let mut apparent_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        for c in &children {
            size_bytes += c.size_bytes;
            apparent_bytes += c.apparent_bytes;
            file_count += c.file_count;
            dir_count += c.dir_count + u64::from(c.is_dir);
        }
        DiskTreeNode {
            name: path.rsplit('/').next().unwrap_or(path).to_string(),
            path: PathBuf::from(path),
            size_bytes,
            apparent_bytes,
            file_count,
            dir_count,
            is_dir: true,
            modified_at: None,
            children,
        }
    }

    // 1. Small tree (<= MAX_IPC_DISK_TREE_NODES) is left completely untouched.
    let mut small = mk_dir(
        "/tmp/small",
        vec![mk_dir(
            "/tmp/small/sub",
            vec![mk_file("/tmp/small/sub/f.bin", 1024)],
        )],
    );
    let before_small = count_disk_tree_nodes(&small);
    assert!(!compact_disk_tree_for_ipc(
        &mut small,
        MAX_IPC_DISK_TREE_NODES
    ));
    assert_eq!(count_disk_tree_nodes(&small), before_small);
    assert_eq!(small.children[0].children.len(), 1);

    // 2. Deep >32k-node tree (40k files across 400 leaf dirs under 4 buckets) compacts under budget
    //    while preserving exact rolled-up totals on root and collapsed parent dirs.
    let mut level1 = Vec::new();
    for b in 0..4usize {
        let mut level2 = Vec::new();
        for d in 0..100usize {
            let mut files = Vec::with_capacity(100);
            for f in 0..100usize {
                files.push(mk_file(
                    &format!("/home/user/cache/b{b}/d{d}/file_{f}.dat"),
                    ((b * 100 + d + f + 1) as u64) * 64,
                ));
            }
            level2.push(mk_dir(&format!("/home/user/cache/b{b}/d{d}"), files));
        }
        level1.push(mk_dir(&format!("/home/user/cache/b{b}"), level2));
    }
    let mut huge = mk_dir("/home/user/cache", level1);
    let orig_total_nodes = count_disk_tree_nodes(&huge);
    assert!(orig_total_nodes > MAX_IPC_DISK_TREE_NODES);
    let expected_size = huge.size_bytes;
    let expected_apparent = huge.apparent_bytes;
    let expected_files = huge.file_count;
    let expected_dirs = huge.dir_count;

    assert!(compact_disk_tree_for_ipc(
        &mut huge,
        MAX_IPC_DISK_TREE_NODES
    ));
    let compacted_nodes = count_disk_tree_nodes(&huge);
    assert!(compacted_nodes <= MAX_IPC_DISK_TREE_NODES);
    assert_eq!(huge.size_bytes, expected_size);
    assert_eq!(huge.apparent_bytes, expected_apparent);
    assert_eq!(huge.file_count, expected_files);
    assert_eq!(huge.dir_count, expected_dirs);

    // JSON payload must fit comfortably inside the 64 MiB daemon IPC limit (and 16 MiB too).
    let json_bytes = serde_json::to_vec(&huge).expect("serialize compacted huge tree");
    assert!(
        json_bytes.len() < 16 * 1024 * 1024,
        "compacted tree serialized to {} bytes",
        json_bytes.len()
    );

    // 3. Extreme flat directory (>35k direct files) keeps top-N largest children and exact totals.
    let flat_files: Vec<DiskTreeNode> = (0..35_000usize)
        .map(|i| mk_file(&format!("/home/user/flat/item_{i:05}.bin"), (i as u64) + 1))
        .collect();
    let mut flat = mk_dir("/home/user/flat", flat_files);
    let flat_expected_sz = flat.size_bytes;
    let flat_expected_app = flat.apparent_bytes;
    let flat_expected_files = flat.file_count;
    assert!(compact_disk_tree_for_ipc(
        &mut flat,
        MAX_IPC_DISK_TREE_NODES
    ));
    assert_eq!(count_disk_tree_nodes(&flat), MAX_IPC_DISK_TREE_NODES);
    assert_eq!(flat.size_bytes, flat_expected_sz);
    assert_eq!(flat.apparent_bytes, flat_expected_app);
    assert_eq!(flat.file_count, flat_expected_files);
    assert_eq!(flat.children[0].size_bytes, 35_000);
}

#[test]
fn find_large_old_files_excludes_cloud_placeholders_by_default_and_includes_when_opted_in() {
    use broomie_analyzer::LargeFileEntry;
    use chrono::Utc;

    // Legacy JSON without `include_cloud_placeholders` defaults to `false`.
    let legacy_filter: LargeOldFilter =
        serde_json::from_str(r#"{"min_size_bytes":100,"min_age_days":null,"top":10}"#)
            .expect("legacy filter json");
    assert!(!legacy_filter.include_cloud_placeholders);

    // `local_bytes()` returns 0 for cloud placeholders, allocated_bytes when non-zero, and
    // falls back to size_bytes for legacy deserialized entries without allocated_bytes.
    let cloud_entry = LargeFileEntry {
        path: std::path::PathBuf::from("/Users/alice/OneDrive/2001-4000.zip"),
        size_bytes: 4 * 1024 * 1024 * 1024,
        allocated_bytes: 0,
        is_cloud_placeholder: true,
        cloud_provider: Some("OneDrive".to_string()),
        age_days: 30,
        modified_at: Utc::now(),
    };
    assert_eq!(cloud_entry.local_bytes(), 0);

    let local_entry = LargeFileEntry {
        path: std::path::PathBuf::from("/Users/alice/Downloads/ubuntu.iso"),
        size_bytes: 10_000,
        allocated_bytes: 8_192,
        is_cloud_placeholder: false,
        cloud_provider: None,
        age_days: 5,
        modified_at: Utc::now(),
    };
    assert_eq!(local_entry.local_bytes(), 8_192);

    let legacy_entry = LargeFileEntry {
        path: std::path::PathBuf::from("/Users/alice/Downloads/legacy.bin"),
        size_bytes: 12_345,
        allocated_bytes: 0,
        is_cloud_placeholder: false,
        cloud_provider: None,
        age_days: 1,
        modified_at: Utc::now(),
    };
    assert_eq!(legacy_entry.local_bytes(), 12_345);

    let tmp = tempdir().unwrap();
    let local_file = tmp.path().join("local_blob.bin");
    write_bytes(&local_file, &vec![0xAB; 65_536]);

    let cancel = CancellationToken::new();
    let local_results = find_large_old_files(
        tmp.path(),
        &LargeOldFilter {
            min_size_bytes: 1024,
            min_age_days: None,
            top: 10,
            include_cloud_placeholders: false,
        },
        &cancel,
    )
    .expect("scan local file");
    assert_eq!(local_results.len(), 1);
    assert_eq!(local_results[0].path, local_file);
    assert!(!local_results[0].is_cloud_placeholder);
    assert!(local_results[0].cloud_provider.is_none());
    assert_eq!(
        local_results[0].local_bytes(),
        local_results[0].allocated_bytes
    );

    #[cfg(target_os = "macos")]
    {
        let onedrive = tmp.path().join("OneDrive");
        std::fs::create_dir_all(&onedrive).unwrap();
        let placeholder = onedrive.join("cloud_only.zip");
        let f = File::create(&placeholder).unwrap();
        f.set_len(50 * 1024 * 1024).unwrap();

        let excluded = find_large_old_files(
            tmp.path(),
            &LargeOldFilter {
                min_size_bytes: 1024,
                min_age_days: None,
                top: 10,
                include_cloud_placeholders: false,
            },
            &cancel,
        )
        .expect("scan excluding placeholders");
        assert!(excluded.iter().all(|e| e.path != placeholder));

        let included = find_large_old_files(
            tmp.path(),
            &LargeOldFilter {
                min_size_bytes: 1024,
                min_age_days: None,
                top: 10,
                include_cloud_placeholders: true,
            },
            &cancel,
        )
        .expect("scan including placeholders");
        let cloud = included
            .iter()
            .find(|e| e.path == placeholder)
            .expect("placeholder included when opted in");
        assert!(cloud.is_cloud_placeholder);
        assert_eq!(cloud.allocated_bytes, 0);
        assert_eq!(cloud.local_bytes(), 0);
        assert_eq!(cloud.cloud_provider.as_deref(), Some("OneDrive"));
    }
}
