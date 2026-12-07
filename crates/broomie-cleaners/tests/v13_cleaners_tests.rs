#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::{self, OpenOptions};
use std::path::Path;
use std::time::{Duration, SystemTime};

use broomie_cleaners::dev::NodeDevCleaner;
use broomie_cleaners::{
    CleanerModule, CleanerProgress, DEFAULT_WIPE_RESERVE_FREE_BYTES, HomeProjectScanner,
    ProjectActivityStatus, ScanContext, WipeFreeSpaceOptions, collect_active_service_working_dirs,
    is_active_service_working_dir_or_cloud_mount, is_cloud_sync_mount_path,
    load_plain_whitelist_file, load_rules, parse_launchd_working_dirs,
    parse_systemd_service_working_dirs, wipe_free_space, wipe_free_space_with_observer,
    wipe_free_space_with_profile,
};
use broomie_platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    StandardPaths, VolumeSanitizationProfile,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn test_profile(os: OsKind) -> PlatformProfile {
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "v13-cleaners-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec],
    }
}

fn write_bytes(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, data).expect("write file");
}

fn set_age_days_tree(root: &Path, days: u64) {
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);
    let mut stack = vec![root.to_path_buf()];
    let mut all = Vec::new();
    while let Some(dir) = stack.pop() {
        all.push(dir.clone());
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    all.push(p);
                }
            }
        }
    }
    all.reverse();
    for p in all {
        if p.is_file() {
            let f = OpenOptions::new().write(true).open(&p).expect("open file");
            f.set_modified(target).expect("set file mtime");
        } else {
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
                if let Ok(f) = OpenOptions::new()
                    .write(true)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(&p)
                {
                    drop(f.set_modified(target));
                }
            }
            #[cfg(not(windows))]
            if let Ok(f) = fs::File::open(&p)
                && let Err(err) = f.set_modified(target)
            {
                eprintln!("skipping dir mtime update on {}: {err}", p.display());
            }
        }
    }
}

#[test]
fn rule_engine_exempts_v13_datasets_and_rules_data_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let user_rules = paths.broomie_user_rules_dir();

    // Non-cleaner dataset TOMLs placed in user rules dir or `data/` subdir must be ignored.
    for metadata_name in [
        "signatures.toml",
        "pricing.toml",
        "mcp_poisoning.toml",
        "app_blueprints.toml",
        "explainer.toml",
        "pup_signatures.toml",
        "triggers.toml",
    ] {
        write_bytes(
            &user_rules.join(metadata_name),
            b"[[entries]]\nkey = \"not-a-cleaner-rule\"\n",
        );
    }
    write_bytes(
        &user_rules.join("data/services_custom.toml"),
        b"[[services]]\nport = 8080\n",
    );

    // One valid cleaner rule alongside the exempted datasets.
    write_bytes(
        &user_rules.join("custom_valid.toml"),
        br#"
id = "app.v13_custom_test"
name = "Custom Test Cache"
description = "Valid user cleaner rule"
category = "App"
risk = "Safe"

[[targets]]
label = "Cache"
paths = ["~/.cache/v13_custom_test/*"]
"#,
    );

    let rules = load_rules(&paths).expect("load_rules must exempt all metadata/data TOMLs");
    assert!(
        rules.iter().any(|r| r.id == "app.v13_custom_test"),
        "valid custom rule should still load"
    );
}

#[tokio::test]
async fn mole_whitelist_service_working_dir_and_cloud_mount_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());

    // 1. Plain-text whitelist via StandardPaths (paths.config_dir.join("whitelist")).
    let kept_proj = home.join("projects").join("kept-by-whitelist");
    write_bytes(&kept_proj.join("package.json"), b"{}");
    write_bytes(
        &kept_proj.join("node_modules/pkg/index.js"),
        b"module.exports=1;",
    );
    set_age_days_tree(&kept_proj, 40);

    // Normal stale project (no whitelist, no service, no cloud sync).
    let stale_proj = home.join("projects").join("normal-stale");
    write_bytes(&stale_proj.join("package.json"), b"{}");
    write_bytes(
        &stale_proj.join("node_modules/pkg/index.js"),
        b"module.exports=1;",
    );
    set_age_days_tree(&stale_proj, 40);

    // Project used as systemd user service WorkingDirectory.
    let svc_proj = home.join("projects").join("active-systemd-api");
    write_bytes(&svc_proj.join("package.json"), b"{}");
    write_bytes(
        &svc_proj.join("node_modules/pkg/index.js"),
        b"module.exports=1;",
    );
    set_age_days_tree(&svc_proj, 40);

    // Project used as macOS LaunchAgent WorkingDirectory.
    let launchd_proj = home.join("projects").join("active-launchd-worker");
    write_bytes(
        &launchd_proj.join("Cargo.toml"),
        b"[package]\nname=\"w\"\nversion=\"0.1.0\"\n",
    );
    write_bytes(&launchd_proj.join("target/debug/worker"), b"bin");
    set_age_days_tree(&launchd_proj, 40);

    // Project residing under a cloud-sync mount (OneDrive / Dropbox).
    let cloud_proj = home.join("OneDrive").join("sync-project");
    write_bytes(&cloud_proj.join("package.json"), b"{}");
    write_bytes(
        &cloud_proj.join("node_modules/pkg/index.js"),
        b"module.exports=1;",
    );
    set_age_days_tree(&cloud_proj, 40);

    let whitelist_file = paths.config_dir.join("whitelist");
    write_bytes(
        &whitelist_file,
        b"# Mole plain-text whitelist\n\n~/projects/kept-by-whitelist\n# comment\n",
    );
    let loaded_whitelist = load_plain_whitelist_file(&paths);
    assert_eq!(
        loaded_whitelist,
        vec![kept_proj.to_string_lossy().into_owned()]
    );

    let unit_path = paths
        .config_dir
        .parent()
        .expect("config parent")
        .join("systemd/user/my-api.service");
    write_bytes(
        &unit_path,
        format!(
            "[Service]\nWorkingDirectory=\"{}\"\nExecStart=/usr/bin/node server.js\n",
            svc_proj.display()
        )
        .as_bytes(),
    );

    let plist_path = home.join("Library/LaunchAgents/com.acme.worker.plist");
    write_bytes(
        &plist_path,
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.acme.worker</string>
  <key>WorkingDirectory</key><string>{}</string>
</dict></plist>"#,
            launchd_proj.display()
        )
        .as_bytes(),
    );

    let parsed_systemd = parse_systemd_service_working_dirs(
        &fs::read_to_string(&unit_path).expect("read systemd unit"),
    );
    assert_eq!(parsed_systemd, vec![svc_proj.clone()]);

    let parsed_launchd =
        parse_launchd_working_dirs(&fs::read_to_string(&plist_path).expect("read launchd plist"));
    assert_eq!(parsed_launchd, vec![launchd_proj.clone()]);

    let active_dirs = collect_active_service_working_dirs(&paths);
    assert!(is_active_service_working_dir_or_cloud_mount(
        &svc_proj.join("node_modules"),
        &active_dirs
    ));
    assert!(is_active_service_working_dir_or_cloud_mount(
        &launchd_proj.join("target"),
        &active_dirs
    ));
    assert!(is_cloud_sync_mount_path(&cloud_proj.join("node_modules")));
    assert!(is_active_service_working_dir_or_cloud_mount(
        &cloud_proj.join("node_modules"),
        &active_dirs
    ));
    assert!(!is_active_service_working_dir_or_cloud_mount(
        &stale_proj.join("node_modules"),
        &active_dirs
    ));

    let profile = test_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::default();
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };
    let cancel = CancellationToken::new();

    let items = HomeProjectScanner::with_root(home.to_path_buf())
        .scan(&ctx, &cancel)
        .await
        .expect("scan projects");

    // Whitelisted project must not be emitted at all.
    assert!(
        !items.iter().any(|i| i.path.starts_with(&kept_proj)),
        "whitelisted project must be excluded: {items:?}"
    );

    // Service WorkingDirectory & cloud-sync mount items must be protected from auto-selection.
    let svc_item = items
        .iter()
        .find(|i| i.path == svc_proj.join("node_modules"))
        .expect("systemd service project item");
    assert!(!svc_item.selected_by_default);
    assert!(
        svc_item
            .notes
            .as_deref()
            .is_some_and(|n| n.contains("WorkingDirectory")),
        "expected WorkingDirectory note: {:?}",
        svc_item.notes
    );

    let launchd_item = items
        .iter()
        .find(|i| i.path == launchd_proj.join("target"))
        .expect("launchd project item");
    assert!(!launchd_item.selected_by_default);

    let cloud_item = items
        .iter()
        .find(|i| i.path == cloud_proj.join("node_modules"))
        .expect("cloud project item");
    assert!(!cloud_item.selected_by_default);
    assert!(
        cloud_item
            .notes
            .as_deref()
            .is_some_and(|n| n.contains("cloud-sync")),
        "expected cloud-sync note: {:?}",
        cloud_item.notes
    );

    // Normal stale project without guards remains auto-selected.
    let stale_item = items
        .iter()
        .find(|i| i.path == stale_proj.join("node_modules"))
        .expect("normal stale project item");
    assert!(matches!(
        stale_item.activity,
        Some(ProjectActivityStatus::Stale { .. })
    ));
    assert!(stale_item.selected_by_default);
}

#[tokio::test]
async fn npkill_streaming_progress_in_project_scan_and_nodejs() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());

    // Create > 130 files inside `node_modules` so multiple 64-file progress chunks stream immediately.
    let proj = home.join("work/stream-app");
    write_bytes(&proj.join("package.json"), b"{}");
    for i in 0..140 {
        write_bytes(
            &proj.join(format!("node_modules/pkg-{i}/index.js")),
            b"export const x = 42;\n",
        );
    }

    // Create > 130 files inside global `~/.npm/_cacache` for NodeDevCleaner streaming.
    for i in 0..140 {
        write_bytes(
            &home.join(format!(".npm/_cacache/entry-{i}.bin")),
            b"cached tarball bytes",
        );
    }

    let profile = test_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    // 1. Project scanner streaming
    let (tx_proj, mut rx_proj) = mpsc::unbounded_channel::<CleanerProgress>();
    let ctx_proj = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: Some(tx_proj),
    };
    let proj_items = HomeProjectScanner::with_root(home.to_path_buf())
        .scan(&ctx_proj, &cancel)
        .await
        .expect("project scan");
    assert_eq!(proj_items.len(), 1);
    drop(ctx_proj);

    let mut proj_updates = Vec::new();
    while let Ok(p) = rx_proj.try_recv() {
        proj_updates.push(p);
    }
    assert!(
        proj_updates.len() >= 2,
        "expected >= 2 incremental project scan progress events, got {}",
        proj_updates.len()
    );
    assert!(
        proj_updates
            .windows(2)
            .all(|w| w[1].found_bytes >= w[0].found_bytes
                && w[1].scanned_files >= w[0].scanned_files)
    );

    // 2. NodeDevCleaner streaming
    let (tx_node, mut rx_node) = mpsc::unbounded_channel::<CleanerProgress>();
    let ctx_node = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: Some(tx_node),
    };
    let node_items = NodeDevCleaner
        .scan(&ctx_node, &cancel)
        .await
        .expect("node cleaner scan");
    assert!(!node_items.is_empty());
    drop(ctx_node);

    let mut node_updates = Vec::new();
    while let Ok(p) = rx_node.try_recv() {
        node_updates.push(p);
    }
    assert!(
        node_updates.len() >= 2,
        "expected >= 2 incremental NodeDevCleaner progress events, got {}",
        node_updates.len()
    );
    assert!(
        node_updates
            .windows(2)
            .all(|w| w[1].found_bytes >= w[0].found_bytes
                && w[1].scanned_files >= w[0].scanned_files)
    );
}

#[test]
fn wipe_free_space_bounds_cancellation_cleanup_and_ssd_warning() {
    let tmp = TempDir::new().expect("tempdir");
    let target = tmp.path().to_path_buf();
    let keep_file = target.join("existing_user_file.txt");
    write_bytes(&keep_file, b"must remain untouched");

    let ssd_profile = VolumeSanitizationProfile {
        is_ssd: Some(true),
        is_cow_fs: false,
        filesystem: Some("ext4".to_string()),
        nist_guidance: "SSD".to_string(),
    };
    let hdd_profile = VolumeSanitizationProfile {
        is_ssd: Some(false),
        is_cow_fs: false,
        filesystem: Some("ext4".to_string()),
        nist_guidance: "HDD".to_string(),
    };

    // 1. Default reserve_free_bytes is 512 MiB.
    assert_eq!(DEFAULT_WIPE_RESERVE_FREE_BYTES, 512 * 1024 * 1024);

    // 2. Dry run writes 0 bytes and emits mandatory SSD/NVMe TRIM & wear warning when non-rotational.
    let dry_opts = WipeFreeSpaceOptions {
        target_dir: target.clone(),
        max_bytes: Some(2 * 1024 * 1024),
        reserve_free_bytes: 0,
        zero_fill: true,
        dry_run: true,
    };
    let cancel = CancellationToken::new();
    let dry_report =
        wipe_free_space_with_profile(&dry_opts, &ssd_profile, None, &cancel).expect("dry run wipe");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.bytes_written, 0);
    assert!(dry_report.cleaned_up_temp_file);
    assert!(dry_report.is_solid_state_or_trim);
    let warn = dry_report
        .ssd_wear_warning
        .as_deref()
        .expect("mandatory SSD warning");
    assert!(warn.contains("TRIM") && warn.contains("wear"));

    // HDD emits no SSD warning.
    let hdd_report =
        wipe_free_space_with_profile(&dry_opts, &hdd_profile, None, &cancel).expect("hdd dry run");
    assert!(!hdd_report.is_solid_state_or_trim);
    assert!(hdd_report.ssd_wear_warning.is_none());

    // 3. Real bounded write (capped at 2 MiB + 128 KiB) writes exact bytes and cleans up temp file.
    let cap = 2 * 1024 * 1024 + 128 * 1024;
    let live_opts = WipeFreeSpaceOptions {
        target_dir: target.clone(),
        max_bytes: Some(cap),
        reserve_free_bytes: 1024 * 1024,
        zero_fill: false,
        dry_run: false,
    };
    let live_report =
        wipe_free_space_with_profile(&live_opts, &ssd_profile, None, &cancel).expect("live wipe");
    assert!(!live_report.dry_run);
    assert!(!live_report.aborted_or_cancelled);
    assert!(live_report.cleaned_up_temp_file);
    assert!(live_report.bytes_written <= cap);
    assert!(live_report.is_solid_state_or_trim);
    assert!(live_report.ssd_wear_warning.is_some());
    assert_eq!(
        fs::read(&keep_file).expect("read keep file"),
        b"must remain untouched"
    );
    assert_no_wipe_temp_files(&target);

    // 4. Pre-cancelled token aborts cleanly with zero bytes written.
    let pre_cancel = CancellationToken::new();
    pre_cancel.cancel();
    let cancelled_report = wipe_free_space(&live_opts, &pre_cancel).expect("pre-cancelled wipe");
    assert!(cancelled_report.aborted_or_cancelled);
    assert_eq!(cancelled_report.bytes_written, 0);
    assert!(cancelled_report.cleaned_up_temp_file);
    assert_no_wipe_temp_files(&target);

    // 5. Mid-wipe cancellation after 1 MiB chunk removes temp file cleanly.
    let big_cap = 16 * 1024 * 1024;
    let mid_opts = WipeFreeSpaceOptions {
        target_dir: target.clone(),
        max_bytes: Some(big_cap),
        reserve_free_bytes: 1024 * 1024,
        zero_fill: true,
        dry_run: false,
    };
    let mid_cancel = CancellationToken::new();
    let (tx, mut rx) = mpsc::unbounded_channel::<CleanerProgress>();
    let cancel_trigger = mid_cancel.clone();
    let mid_report = wipe_free_space_with_observer(
        &mid_opts,
        |progress| {
            tx.send(progress).expect("send wipe progress");
            cancel_trigger.cancel();
        },
        &mid_cancel,
    )
    .expect("mid-cancelled wipe");
    drop(tx);
    assert!(rx.try_recv().is_ok());
    assert!(mid_report.aborted_or_cancelled);
    assert!(mid_report.cleaned_up_temp_file);
    assert!(mid_report.bytes_written > 0);
    assert!(mid_report.bytes_written < big_cap);
    assert_no_wipe_temp_files(&target);

    // 6. Excessive reserve_free_bytes writes 0 bytes safely.
    let huge_reserve = WipeFreeSpaceOptions {
        target_dir: target.clone(),
        max_bytes: Some(1024 * 1024),
        reserve_free_bytes: u64::MAX / 2,
        zero_fill: true,
        dry_run: false,
    };
    let reserve_report = wipe_free_space(&huge_reserve, &cancel).expect("reserve cap");
    assert_eq!(reserve_report.bytes_written, 0);
    assert!(reserve_report.cleaned_up_temp_file);
    assert_no_wipe_temp_files(&target);

    // 7. Symlinked target_dir is rejected.
    #[cfg(unix)]
    {
        let symlink_target = tmp.path().join("sym_target");
        std::os::unix::fs::symlink(&target, &symlink_target).expect("symlink target");
        let sym_opts = WipeFreeSpaceOptions {
            target_dir: symlink_target,
            max_bytes: Some(1024),
            reserve_free_bytes: 0,
            zero_fill: true,
            dry_run: true,
        };
        assert!(wipe_free_space(&sym_opts, &cancel).is_err());
    }
}

fn assert_no_wipe_temp_files(dir: &Path) {
    for entry in fs::read_dir(dir).expect("read target dir").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".broomie-wipe-"),
            "stale wipe temp file left behind: {name}"
        );
    }
}
