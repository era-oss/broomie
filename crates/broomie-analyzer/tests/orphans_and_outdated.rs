use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use broomie_analyzer::{
    AppSource, InstalledApp, OutdatedPackage, OutdatedReport, RemnantConfidence, RemnantKind,
    WindowsEntryKind, WindowsUninstallEntry, collect_outdated_packages, find_app_remnants,
    find_orphaned_app_data, find_orphaned_windows_entries, is_personal_user_data_remnant,
    list_installed_apps, parse_brew_outdated_json, parse_flatpak_updates,
    parse_info_plist_strings_name, parse_mise_outdated_json, parse_pacman_qu,
    parse_windows_uninstall_entries, parse_winget_upgrade,
};
use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

fn write_bytes(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        assert!(fs::create_dir_all(parent).is_ok());
    }
    let Ok(mut f) = File::create(path) else {
        panic!("failed to create test file {}", path.display());
    };
    assert!(f.write_all(data).is_ok());
    assert!(f.sync_all().is_ok());
}

fn backdate_file(path: &Path, days_ago: u64) {
    let target = SystemTime::now() - Duration::from_secs(days_ago * 86_400);
    let Ok(f) = File::options().write(true).open(path) else {
        panic!("failed to open test file {}", path.display());
    };
    assert!(f.set_modified(target).is_ok());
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
fn orphaned_app_data_scores_confidence_preserves_allowlist_and_installed_siblings() {
    let Ok(tmp) = tempdir() else {
        panic!("tempdir creation failed");
    };
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let mac_profile = synthetic_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });

    // 1. Strict system/runtime/AI/shared-vendor allowlist entries (MUST all be ignored).
    let allowlisted_app_support = [
        "Apple",
        "Microsoft",
        "Adobe",
        "Google",
        "Mozilla",
        "broomie",
        "claude",
        "codex",
        "gemini",
        "opencode",
        "cursor",
        "antigravity",
        "docker",
        "podman",
        "cargo",
        "rustup",
        "mise",
        "npm",
        "pnpm",
        "go",
        "git",
        "ssh",
        "gnupg",
    ];
    for name in allowlisted_app_support {
        write_bytes(
            &home
                .join("Library/Application Support")
                .join(name)
                .join("keep.dat"),
            b"important",
        );
    }
    write_bytes(
        &home.join("Library/Preferences/com.apple.Safari.plist"),
        b"plist",
    );

    // 2. Installed apps and siblings (MUST all be ignored).
    let installed = vec![
        InstalledApp {
            name: "Slack".to_string(),
            identifier: "com.tinyspeck.slackmacgap".to_string(),
            version: Some("4.40.0".to_string()),
            install_path: Some(PathBuf::from("/Applications/Slack.app")),
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::MacAppBundle,
            icon_path: None,
        },
        InstalledApp {
            name: "Acme Editor".to_string(),
            identifier: "com.acme.editor".to_string(),
            version: Some("1.0".to_string()),
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::MacAppBundle,
            icon_path: None,
        },
    ];
    write_bytes(
        &home.join("Library/Application Support/Slack/IndexedDB.dat"),
        b"slack-data",
    );
    write_bytes(
        &home.join("Library/Containers/com.tinyspeck.slackmacgap/Data/state"),
        b"container",
    );
    write_bytes(
        &home.join("Library/Application Support/com.acme.editor.beta/state.db"),
        b"sibling",
    );

    // 3. High confidence: reverse-DNS bundle ID with no installed app/sibling.
    write_bytes(
        &home.join("Library/Application Support/com.vendor.oldapp/db.bin"),
        &[1u8; 256],
    );
    write_bytes(
        &home.join("Library/LaunchAgents/com.vendor.oldapp.plist"),
        b"<plist/>",
    );
    write_bytes(
        &home.join("Library/Containers/org.legacy.widget/Data/x"),
        &[2u8; 64],
    );

    // 4. High confidence: standalone uninstalled app folder that is stale (> 30 days).
    let stale_file = home.join("Library/Caches/StaleSketchApp/cache.bin");
    write_bytes(&stale_file, &[3u8; 512]);
    backdate_file(&stale_file, 45);

    // 5. Medium confidence: standalone app-named folder (modified recently, <= 30 days).
    write_bytes(
        &home.join("Library/Application Support/RecentGhostApp/config.json"),
        &[4u8; 128],
    );

    // 6. Low confidence: short, generic, and vendor-like folders.
    write_bytes(&home.join("Library/Caches/xy/blob"), &[5u8; 32]);
    write_bytes(
        &home.join("Library/Application Support/tmp/scratch"),
        &[6u8; 32],
    );
    write_bytes(
        &home.join("Library/Application Support/Globex Software/meta"),
        &[7u8; 32],
    );

    let results = find_orphaned_app_data(&mac_profile, &paths, &installed);

    // Ensure none of the allowlisted or installed/sibling entries leaked.
    for entry in &results {
        let guess_lower = entry.app_guess.to_ascii_lowercase();
        assert!(
            !allowlisted_app_support
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&guess_lower)),
            "allowlisted entry leaked: {:?}",
            entry
        );
        assert!(
            !guess_lower.contains("apple")
                && !guess_lower.contains("slack")
                && !guess_lower.contains("acme.editor"),
            "installed/system entry leaked: {:?}",
            entry
        );
        // Critical invariant: ONLY High confidence entries have selected_by_default == true.
        assert_eq!(
            entry.selected_by_default,
            entry.confidence == RemnantConfidence::High,
            "selected_by_default mismatch for {:?}",
            entry
        );
    }

    // Verify expected High, Medium, and Low entries are present.
    let oldapp = results
        .iter()
        .find(|e| e.app_guess == "com.vendor.oldapp" && e.kind == RemnantKind::Data);
    assert!(oldapp.is_some());
    if let Some(e) = oldapp {
        assert_eq!(e.confidence, RemnantConfidence::High);
        assert!(e.selected_by_default);
    }

    let stale = results.iter().find(|e| e.app_guess == "StaleSketchApp");
    assert!(stale.is_some());
    if let Some(e) = stale {
        assert_eq!(e.confidence, RemnantConfidence::High);
        assert!(e.selected_by_default);
    }

    let medium = results.iter().find(|e| e.app_guess == "RecentGhostApp");
    assert!(medium.is_some());
    if let Some(e) = medium {
        assert_eq!(e.confidence, RemnantConfidence::Medium);
        assert!(!e.selected_by_default);
    }

    for low_name in ["xy", "tmp", "Globex Software"] {
        let low = results.iter().find(|e| e.app_guess == low_name);
        assert!(low.is_some(), "missing Low entry {low_name}");
        if let Some(e) = low {
            assert_eq!(e.confidence, RemnantConfidence::Low);
            assert!(!e.selected_by_default);
        }
    }

    // Verify sorting: confidence desc, then size_bytes desc.
    for pair in results.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        assert!(
            a.confidence > b.confidence
                || (a.confidence == b.confidence && a.size_bytes >= b.size_bytes),
            "out of order: {:?} before {:?}",
            a,
            b
        );
    }
}

#[test]
fn orphaned_app_data_linux_and_windows_roots_preserve_allowlist() {
    let Ok(tmp) = tempdir() else {
        panic!("tempdir creation failed");
    };
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());

    // Linux allowlist + orphan
    for sys in [
        ".config/systemd/user.conf",
        ".config/hypr/hyprland.conf",
        ".config/omarchy/config.toml",
        ".config/fontconfig/fonts.conf",
        ".config/gnome/settings",
        ".config/kde/rc",
        ".local/share/applications/app.desktop",
        ".local/share/icons/hicolor",
        ".local/share/themes/dark",
        ".local/share/Trash/info",
        ".cache/fontconfig/cache",
    ] {
        write_bytes(&home.join(sys), b"sys");
    }
    write_bytes(&home.join(".config/io.dead.App/prefs.toml"), b"orphan");

    let linux_profile = synthetic_profile(OsKind::Linux(LinuxDistro::Omarchy));
    let linux_orphans = find_orphaned_app_data(&linux_profile, &paths, &[]);
    assert_eq!(linux_orphans.len(), 1);
    assert_eq!(linux_orphans[0].app_guess, "io.dead.App");
    assert_eq!(linux_orphans[0].confidence, RemnantConfidence::High);
    assert!(linux_orphans[0].selected_by_default);

    // Windows allowlist + orphan
    write_bytes(&home.join("AppData/Roaming/Microsoft/Protect/x"), b"sys");
    write_bytes(&home.join("AppData/Local/Google/Chrome/x"), b"sys");
    write_bytes(&home.join("AppData/Roaming/OldWinTracker/cfg.ini"), b"win");

    let win_profile = synthetic_profile(OsKind::Windows {
        build: "26100".to_string(),
    });
    let win_orphans = find_orphaned_app_data(&win_profile, &paths, &[]);
    assert_eq!(win_orphans.len(), 1);
    assert_eq!(win_orphans[0].app_guess, "OldWinTracker");
    assert_eq!(win_orphans[0].confidence, RemnantConfidence::Medium);
    assert!(!win_orphans[0].selected_by_default);
}

#[test]
fn parse_info_plist_strings_handles_utf8_and_utf16_le_be() {
    let utf8_sample = br#"
/* Localized Info.plist keys */
"CFBundleName" = "ShortName";
"CFBundleDisplayName" = "My \"Localized\" App";
"#;
    assert_eq!(
        parse_info_plist_strings_name(utf8_sample).as_deref(),
        Some("My \"Localized\" App")
    );

    let fallback_sample = b"// Only CFBundleName\nCFBundleName = \"FallbackBundle\";\n";
    assert_eq!(
        parse_info_plist_strings_name(fallback_sample).as_deref(),
        Some("FallbackBundle")
    );

    // UTF-16LE with BOM + Unicode characters
    let text = "\"CFBundleDisplayName\" = \"Broomie アプリ\";\n";
    let mut utf16_le = vec![0xFFu8, 0xFEu8];
    for unit in text.encode_utf16() {
        utf16_le.extend_from_slice(&unit.to_le_bytes());
    }
    assert_eq!(
        parse_info_plist_strings_name(&utf16_le).as_deref(),
        Some("Broomie アプリ")
    );

    // UTF-16BE with BOM
    let mut utf16_be = vec![0xFEu8, 0xFFu8];
    for unit in "\"CFBundleName\" = \"MacAppBE\";".encode_utf16() {
        utf16_be.extend_from_slice(&unit.to_be_bytes());
    }
    assert_eq!(
        parse_info_plist_strings_name(&utf16_be).as_deref(),
        Some("MacAppBE")
    );

    assert_eq!(parse_info_plist_strings_name(b""), None);
}

#[test]
fn personal_user_data_remnant_classifies_keep_data_correctly() {
    // True: personal user data
    assert!(is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/Group Containers/group.com.vendor.notes"),
        RemnantKind::Data
    ));
    assert!(is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/Application Support/Firefox/Profiles/abc.default"),
        RemnantKind::Data
    ));
    assert!(is_personal_user_data_remnant(
        Path::new("/home/alice/.config/google-chrome/Default"),
        RemnantKind::Config
    ));
    assert!(is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/Containers/com.utmapp.UTM/Data/Ubuntu.qcow2"),
        RemnantKind::Data
    ));
    assert!(is_personal_user_data_remnant(
        Path::new("/home/alice/.local/share/HollowKnight/saves"),
        RemnantKind::Data
    ));
    assert!(is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/Application Support/NotesApp/user_notes.sqlite"),
        RemnantKind::Data
    ));

    // False: disposable caches, logs, preferences, saved-state, launch agents
    assert!(!is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/Caches/com.vendor.oldapp"),
        RemnantKind::Cache
    ));
    assert!(!is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/Logs/OldApp"),
        RemnantKind::Log
    ));
    assert!(!is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/Saved Application State/com.vendor.oldapp.savedState"),
        RemnantKind::Log
    ));
    assert!(!is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/Preferences/com.vendor.oldapp.plist"),
        RemnantKind::Config
    ));
    assert!(!is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/LaunchAgents/com.vendor.oldapp.plist"),
        RemnantKind::LaunchAgent
    ));
    assert!(!is_personal_user_data_remnant(
        Path::new("/Users/alice/Library/Application Support/OldApp/Cache"),
        RemnantKind::Data
    ));

    // On-disk SQLite inside a generic Data folder should also be detected as personal user data.
    let Ok(tmp) = tempdir() else {
        panic!("tempdir creation failed");
    };
    let app_dir = tmp.path().join("Library/Application Support/JournalApp");
    write_bytes(&app_dir.join("storage/entries.sqlite3"), b"SQLite format 3");
    assert!(is_personal_user_data_remnant(&app_dir, RemnantKind::Data));
}

#[test]
fn windows_uninstall_parser_and_orphan_detector_work_cross_platform() {
    let Ok(tmp) = tempdir() else {
        panic!("tempdir creation failed");
    };
    let existing_exe = tmp.path().join("InstalledApp/app.exe");
    write_bytes(&existing_exe, b"MZ");
    let existing_dir = tmp.path().join("PartialGhost");
    assert!(fs::create_dir_all(&existing_dir).is_ok());

    let tsv = format!(
        "RegistryKey\tDisplayName\tInstallLocation\tExecutablePath\tUninstallString\tKind\n\
         HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\InstalledApp\tInstalled App\t{}\t{}\t\"{}\"\tUninstall\n\
         HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\GhostApp\tGhost App\tC:\\Program Files\\GhostApp\tC:\\Program Files\\GhostApp\\ghost.exe\t\"C:\\Program Files\\GhostApp\\unins000.exe\" /S\tUninstall\n\
         HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\PartialGhost\tPartial Ghost\t{}\t{}\\missing.exe\t\tUninstall\n\
         HKLM\\SYSTEM\\CurrentControlSet\\Services\\OldUpdaterSvc\tOld Updater Service\t\tC:\\Program Files\\OldUpdater\\svc.exe\t\tService\n\
         Task:\\OldAppAutoUpdate\tOld App Auto Update\t\tC:\\Program Files\\OldApp\\updater.exe\t\tScheduledTask\n\
         HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\MicrosoftEdge\tMicrosoft\t\tC:\\Windows\\System32\\edge.exe\t\tUninstall\n",
        existing_exe
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .display(),
        existing_exe.display(),
        existing_exe.display(),
        existing_dir.display(),
        existing_dir.display(),
    );

    let parsed = parse_windows_uninstall_entries(&tsv);
    assert_eq!(parsed.len(), 6);
    assert_eq!(parsed[3].kind, WindowsEntryKind::Service);
    assert_eq!(parsed[4].kind, WindowsEntryKind::ScheduledTask);

    let orphaned = find_orphaned_windows_entries(&parsed);
    // InstalledApp (exe exists) and Microsoft (allowlisted/System32) must NOT be reported.
    assert_eq!(orphaned.len(), 4);
    assert!(!orphaned.iter().any(|o| o.app_guess == "Installed App"));
    assert!(!orphaned.iter().any(|o| o.app_guess == "Microsoft"));

    let ghost = orphaned.iter().find(|o| o.app_guess == "Ghost App");
    assert!(ghost.is_some());
    if let Some(g) = ghost {
        assert_eq!(g.confidence, RemnantConfidence::High);
        assert!(g.selected_by_default);
        assert_eq!(g.kind, RemnantKind::Config);
    }

    let svc = orphaned
        .iter()
        .find(|o| o.app_guess == "Old Updater Service");
    assert!(svc.is_some());
    if let Some(s) = svc {
        assert_eq!(s.confidence, RemnantConfidence::High);
        assert!(s.selected_by_default);
        assert_eq!(s.kind, RemnantKind::LaunchAgent);
    }

    let partial = orphaned.iter().find(|o| o.app_guess == "Partial Ghost");
    assert!(partial.is_some());
    if let Some(p) = partial {
        assert_eq!(p.confidence, RemnantConfidence::Medium);
        assert!(!p.selected_by_default);
    }

    // Headerless TSV with quoted UninstallString args also parses cleanly.
    let direct_entries = parse_windows_uninstall_entries(
        "HKCU\\Uninstall\\Foo\tFoo Tool\tC:\\NoSuchDir\\foo\t\"C:\\NoSuchDir\\foo\\uninst.exe\" /SILENT",
    );
    assert_eq!(direct_entries.len(), 1);
    assert_eq!(
        direct_entries[0],
        WindowsUninstallEntry {
            registry_key: "HKCU\\Uninstall\\Foo".to_string(),
            display_name: "Foo Tool".to_string(),
            install_location: Some(PathBuf::from("C:\\NoSuchDir\\foo")),
            executable_path: Some(PathBuf::from("C:\\NoSuchDir\\foo\\uninst.exe")),
            uninstall_string: Some("\"C:\\NoSuchDir\\foo\\uninst.exe\" /SILENT".to_string()),
            kind: WindowsEntryKind::UninstallKey,
        }
    );
}

#[test]
fn outdated_parsers_handle_all_five_managers_and_malformed_inputs() {
    // 1. Homebrew JSON v2
    let brew_json = r#"{
        "formulae": [
            {
                "name": "ripgrep",
                "installed_versions": ["14.1.0"],
                "current_version": "14.1.1",
                "pinned": false
            }
        ],
        "casks": [
            {
                "name": "raycast",
                "installed_versions": ["1.88.0"],
                "current_version": "1.89.0"
            }
        ]
    }"#;
    let brew = parse_brew_outdated_json(brew_json);
    assert_eq!(
        brew,
        vec![
            OutdatedPackage {
                manager: "brew".to_string(),
                name: "ripgrep".to_string(),
                current_version: "14.1.0".to_string(),
                latest_version: "14.1.1".to_string(),
                update_command: "brew upgrade ripgrep".to_string(),
            },
            OutdatedPackage {
                manager: "brew".to_string(),
                name: "raycast".to_string(),
                current_version: "1.88.0".to_string(),
                latest_version: "1.89.0".to_string(),
                update_command: "brew upgrade --cask raycast".to_string(),
            },
        ]
    );
    assert!(parse_brew_outdated_json("not json").is_empty());

    // 2. pacman -Qu
    let pacman_raw = "\
:: Synchronizing...\n\
neovim 0.10.2-1 -> 0.10.3-1\n\
mesa 1:24.3.0-1 -> 1:24.3.1-1 [ignored]\n";
    let pacman = parse_pacman_qu(pacman_raw);
    assert_eq!(pacman.len(), 2);
    assert_eq!(pacman[0].manager, "pacman");
    assert_eq!(pacman[0].name, "neovim");
    assert_eq!(pacman[0].current_version, "0.10.2-1");
    assert_eq!(pacman[0].latest_version, "0.10.3-1");
    assert_eq!(pacman[1].name, "mesa");
    assert_eq!(pacman[1].latest_version, "1:24.3.1-1");

    // 3. flatpak remote-ls --updates --columns=application,version
    let flatpak_raw = "\
Application\tVersion\n\
org.mozilla.firefox\t135.0.1\n\
org.gimp.GIMP\t2.10.38\n";
    let flatpak = parse_flatpak_updates(flatpak_raw);
    assert_eq!(flatpak.len(), 2);
    assert_eq!(flatpak[0].manager, "flatpak");
    assert_eq!(flatpak[0].name, "org.mozilla.firefox");
    assert_eq!(flatpak[0].latest_version, "135.0.1");
    assert_eq!(
        flatpak[0].update_command,
        "flatpak update org.mozilla.firefox"
    );

    // 4. winget upgrade --accept-source-agreements
    let winget_raw = "\
-\r\\\r|\r/\rName                        Id                           Version       Available     Source\n\
---------------------------------------------------------------------------------------------------\n\
Mozilla Firefox             Mozilla.Firefox              134.0.2       135.0         winget\n\
Git                         Git.Git                      < 2.47.1      2.48.1        winget\n\
2 upgrades available.\n";
    let winget = parse_winget_upgrade(winget_raw);
    assert_eq!(winget.len(), 2);
    assert_eq!(winget[0].manager, "winget");
    assert_eq!(winget[0].name, "Mozilla.Firefox");
    assert_eq!(winget[0].current_version, "134.0.2");
    assert_eq!(winget[0].latest_version, "135.0");
    assert_eq!(
        winget[0].update_command,
        "winget upgrade --id Mozilla.Firefox"
    );
    assert_eq!(winget[1].name, "Git.Git");
    assert_eq!(winget[1].current_version, "< 2.47.1");
    assert_eq!(winget[1].latest_version, "2.48.1");

    // 5. mise outdated --json
    let mise_raw = r#"{
        "uninstalled-tool": {
            "name": "uninstalled-tool",
            "requested": "latest",
            "current": null,
            "latest": "1.2.3"
        },
        "uv": {
            "name": "uv",
            "requested": "latest",
            "current": "0.13.10",
            "latest": "0.13.12"
        },
        "node": {
            "name": "node",
            "requested": "22",
            "current": "22.11.0",
            "latest": "22.13.0"
        }
    }"#;
    let mise = parse_mise_outdated_json(mise_raw);
    assert_eq!(mise.len(), 2);
    assert!(mise.iter().any(|p| {
        p.manager == "mise"
            && p.name == "uv"
            && p.current_version == "0.13.10"
            && p.latest_version == "0.13.12"
            && p.update_command == "mise upgrade uv"
    }));
    assert!(parse_mise_outdated_json("{}").is_empty());
}

#[test]
fn winget_upgrade_parser_handles_utf8_ellipsis_single_space_and_shifted_columns() {
    let raw = "\
Name                        Id                           Version       Available     Source
---------------------------------------------------------------------------------------------------
Café Reader Pro 2025 Editi… Cafe.ReaderPro               1.2.3         1.3.0         winget
Microsoft Visual C++ 2022… Microsoft.VCRedist.2015+.x64   14.40.33816.0 14.42.34433.0 winget
日本語アプリ名              Vendor.JapaneseApp           1.0.0         2.0.0         winget
Some App                    Very.Long.Package.Identifier.12345  < 3.1.0  3.2.0       msstore
4 upgrades available.
";
    let parsed = parse_winget_upgrade(raw);
    assert_eq!(parsed.len(), 4, "parsed winget entries: {parsed:?}");

    assert_eq!(parsed[0].name, "Cafe.ReaderPro");
    assert_eq!(parsed[0].current_version, "1.2.3");
    assert_eq!(parsed[0].latest_version, "1.3.0");

    assert_eq!(parsed[1].name, "Microsoft.VCRedist.2015+.x64");
    assert_eq!(parsed[1].current_version, "14.40.33816.0");
    assert_eq!(parsed[1].latest_version, "14.42.34433.0");

    assert_eq!(parsed[2].name, "Vendor.JapaneseApp");
    assert_eq!(parsed[2].current_version, "1.0.0");
    assert_eq!(parsed[2].latest_version, "2.0.0");

    assert_eq!(parsed[3].name, "Very.Long.Package.Identifier.12345");
    assert_eq!(parsed[3].current_version, "< 3.1.0");
    assert_eq!(parsed[3].latest_version, "3.2.0");
}

#[test]
fn collect_outdated_packages_honors_cancellation_and_serializes_report() {
    let profile = synthetic_profile(OsKind::Linux(LinuxDistro::Arch));
    let cancel = CancellationToken::new();
    cancel.cancel();

    let report = collect_outdated_packages(&profile, &cancel);
    assert!(report.packages.is_empty());
    assert!(report.checked_managers.is_empty());

    // Verify OutdatedReport JSON roundtrip.
    let sample = OutdatedReport {
        packages: vec![OutdatedPackage {
            manager: "pacman".to_string(),
            name: "ripgrep".to_string(),
            current_version: "14.1.0-1".to_string(),
            latest_version: "14.1.1-1".to_string(),
            update_command: "sudo pacman -Syu".to_string(),
        }],
        checked_managers: vec!["pacman".to_string()],
        duration_ms: 42,
    };
    let Ok(json) = serde_json::to_string(&sample) else {
        panic!("serialize OutdatedReport failed");
    };
    let Ok(decoded) = serde_json::from_str::<OutdatedReport>(&json) else {
        panic!("deserialize OutdatedReport failed");
    };
    assert_eq!(decoded, sample);
}

#[test]
fn data01_uninstaller_safety_allowlist_windows_paths_macos_depth2_and_stale_fail_safe() {
    let tmp = tempdir().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());

    // 1. Windows %LOCALAPPDATA% Programs/Packages and macOS ByHost/MobileSync are allowlisted.
    write_bytes(&home.join("AppData/Local/Programs/MyApp/app.exe"), b"exe");
    write_bytes(&home.join("AppData/Local/Packages/Pkg_123/db"), b"pkg");
    let win_profile = synthetic_profile(OsKind::Windows {
        build: "26100".to_string(),
    });
    let win_orphans = find_orphaned_app_data(&win_profile, &paths, &[]);
    assert!(
        win_orphans.is_empty(),
        "Programs/Packages in LOCALAPPDATA must never be flagged as orphans: {win_orphans:?}"
    );

    write_bytes(
        &home.join("Library/Preferences/ByHost/com.apple.window.plist"),
        b"plist",
    );
    write_bytes(
        &home.join("Library/Application Support/MobileSync/Backup/data"),
        b"backup",
    );
    let mac_profile = synthetic_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let mac_orphans = find_orphaned_app_data(&mac_profile, &paths, &[]);
    assert!(
        !mac_orphans.iter().any(|e| matches!(
            e.app_guess.to_ascii_lowercase().as_str(),
            "byhost" | "mobilesync"
        )),
        "ByHost/MobileSync must never be flagged as orphans: {mac_orphans:?}"
    );
    let mac_remnants = find_app_remnants(&paths, &[], None).expect("remnants");
    assert!(
        !mac_remnants.iter().any(|r| {
            r.path.ends_with("Preferences/ByHost")
                || r.path.ends_with("Application Support/MobileSync")
                || r.path.ends_with("AppData/Local/Programs")
                || r.path.ends_with("AppData/Local/Packages")
        }),
        "find_app_remnants must skip ByHost/MobileSync/Programs/Packages"
    );

    // 2. Windows launchers and protected SystemRoot/\??\System32 paths are not flagged missing.
    let win_tsv = "\
RegistryKey\tDisplayName\tInstallLocation\tExecutablePath\tUninstallString\tKind\n\
HKLM\\Uninstall\\MsiApp\tMsi App\t\t\tmsiexec /X{1111-2222}\tUninstall\n\
HKLM\\Uninstall\\RundllApp\tRundll App\t\t\trundll32.exe advpack.dll,LaunchINFSection\tUninstall\n\
HKLM\\Uninstall\\CmdApp\tCmd App\t\t\tcmd.exe /c echo bye\tUninstall\n\
HKLM\\SYSTEM\\Services\\SysRootSvc\tSysRoot Service\t\t%SystemRoot%\\System32\\svchost.exe\t\tService\n\
HKLM\\SYSTEM\\Services\\KernelSysRoot\tKernel SysRoot\t\t\\SystemRoot\\System32\\drivers\\disk.sys\t\tService\n\
HKLM\\SYSTEM\\Services\\NtDevicePath\tNT Path Svc\t\t\\??\\C:\\Windows\\System32\\csrss.exe\t\tService\n\
HKLM\\SYSTEM\\Services\\RelSys32\tRel Sys32 Svc\t\tSystem32\\drivers\\null.sys\t\tService\n\
CustomApp\tmsiexec /X{9999-8888}\n";
    let parsed = parse_windows_uninstall_entries(win_tsv);
    assert_eq!(parsed.len(), 8);
    let win_entries_orphaned = find_orphaned_windows_entries(&parsed);
    assert!(
        win_entries_orphaned.is_empty(),
        "Windows system launchers and SystemRoot/\\??\\/System32 paths must not be flagged: {win_entries_orphaned:?}"
    );

    // 3. Stale check fails safe (Medium, selected_by_default = false) when depth > 3 or > 512 entries.
    let deep_dir = home.join(".config/DeepActiveApp");
    let deep_file = deep_dir.join("a/b/c/d/fresh.txt");
    write_bytes(&deep_file, b"deep");
    backdate_file(&deep_file, 60);

    let many_dir = home.join(".config/ManyFilesApp");
    for i in 0..520 {
        let f = many_dir.join(format!("f_{i:03}.dat"));
        write_bytes(&f, b"x");
        backdate_file(&f, 60);
    }

    let linux_profile = synthetic_profile(OsKind::Linux(LinuxDistro::Arch));
    let linux_orphans = find_orphaned_app_data(&linux_profile, &paths, &[]);
    for app in ["DeepActiveApp", "ManyFilesApp"] {
        let entry = linux_orphans
            .iter()
            .find(|e| e.app_guess == app)
            .unwrap_or_else(|| panic!("expected {app} in linux_orphans"));
        assert_eq!(
            entry.confidence,
            RemnantConfidence::Medium,
            "{app} hitting depth/entry cap must fail safe to Medium"
        );
        assert!(!entry.selected_by_default);
    }

    // 4. macOS ~/Applications depth-2 vendor subfolder bundle discovery.
    let vendor_app = home.join("Applications/VendorSuite/NestedTool.app");
    write_bytes(
        &vendor_app.join("Contents/Info.plist"),
        b"<plist><dict><key>CFBundleName</key><string>NestedTool</string><key>CFBundleIdentifier</key><string>com.vendor.nestedtool</string></dict></plist>",
    );
    let installed_mac = list_installed_apps(&mac_profile, &paths).expect("list mac apps");
    assert!(
        installed_mac
            .iter()
            .any(|a| a.identifier == "com.vendor.nestedtool"),
        "expected depth-2 vendor subfolder .app to be discovered: {installed_mac:?}"
    );
}
