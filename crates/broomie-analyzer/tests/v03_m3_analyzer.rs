#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use broomie_analyzer::{
    AppRemnant, AppSource, DedupeAction, DiskTreeNode, InstalledApp,
    build_windows_reg_backup_command, deduplicate_group_zero_loss, diff_disk_snapshots,
    export_ncdu_json, find_app_factory_reset_remnants, find_broken_and_mismatched_files,
    find_duplicates, find_forced_uninstall_remnants, find_media_duplicates, import_ncdu_json,
    infer_windows_silent_uninstall_plan, list_browser_extensions,
    parse_windows_silent_uninstall_plan, query_file_physical_offset,
    scan_disk_tree_with_cloud_stats,
};
use broomie_platform::StandardPaths;
use chrono::{DateTime, Utc};
use serde_json::Value;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

fn test_paths(home: &Path) -> StandardPaths {
    StandardPaths {
        home: home.to_path_buf(),
        config_dir: home.join(".config/broomie"),
        data_dir: home.join(".local/share/broomie"),
        cache_dir: home.join(".cache/broomie"),
        state_dir: home.join(".local/state/broomie"),
        temp_dir: home.join("tmp"),
        trash_dirs: vec![home.join(".local/share/Trash")],
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut f = File::create(path).unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

#[cfg(unix)]
fn inode_id(path: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path).unwrap();
    (m.dev(), m.ino())
}

// ---------------------------------------------------------------------------
// F01 — Zero-Loss Deduplication (Reflink / Hardlink / Dry-Run / Zero-Surprise)
// ---------------------------------------------------------------------------

#[test]
fn f01_dedupe_dry_run_hardlink_reflink_and_safety_guards() {
    let dir = tempdir().unwrap();
    let payload = vec![0xAB; 16 * 1024];
    let keep = dir.path().join("keep.bin");
    let dup1 = dir.path().join("dup1.bin");
    let dup2 = dir.path().join("dup2.bin");
    let mismatch = dir.path().join("mismatch.bin");

    write_file(&keep, &payload);
    write_file(&dup1, &payload);
    write_file(&dup2, &payload);
    let mut diff_payload = payload.clone();
    diff_payload[100] = 0xCD;
    write_file(&mismatch, &diff_payload);

    #[cfg(unix)]
    let (keep_ino, dup1_ino_before) = (inode_id(&keep), inode_id(&dup1));
    #[cfg(unix)]
    assert_ne!(keep_ino, dup1_ino_before);

    // 1. Dry run reports reclaimable bytes without mutating disk.
    let dry = deduplicate_group_zero_loss(
        &keep,
        &[dup1.clone(), mismatch.clone()],
        DedupeAction::Hardlink,
        true,
    );
    assert!(dry.dry_run);
    assert_eq!(dry.succeeded_count, 1);
    assert_eq!(dry.failed_count, 1);
    assert_eq!(dry.total_reclaimed_bytes, payload.len() as u64);
    assert!(dry.results[0].succeeded);
    assert!(!dry.results[1].succeeded);
    #[cfg(unix)]
    assert_eq!(inode_id(&dup1), dup1_ino_before);

    // 2. Live Hardlink deduplicates dup1 and refuses mismatched content.
    let hard = deduplicate_group_zero_loss(
        &keep,
        &[dup1.clone(), mismatch.clone()],
        DedupeAction::Hardlink,
        false,
    );
    assert!(!hard.dry_run);
    assert_eq!(hard.succeeded_count, 1);
    assert_eq!(hard.failed_count, 1);
    assert_eq!(hard.total_reclaimed_bytes, payload.len() as u64);
    assert_eq!(fs::read(&dup1).unwrap(), payload);
    #[cfg(unix)]
    assert_eq!(inode_id(&dup1), keep_ino);

    // Running Hardlink again on an already-hardlinked target refuses same-inode target.
    let already = deduplicate_group_zero_loss(
        &keep,
        std::slice::from_ref(&dup1),
        DedupeAction::Hardlink,
        false,
    );
    assert_eq!(already.failed_count, 1);
    assert_eq!(already.succeeded_count, 0);

    // 3. Reflink either succeeds with CoW clone OR explicitly reports skipped_unsupported
    //    WITHOUT ever silently downgrades to hardlink!
    #[cfg(unix)]
    let dup2_ino_before = inode_id(&dup2);
    let reflink_res = deduplicate_group_zero_loss(
        &keep,
        std::slice::from_ref(&dup2),
        DedupeAction::Reflink,
        false,
    );
    assert_eq!(reflink_res.results.len(), 1);
    let item = &reflink_res.results[0];
    if item.succeeded {
        assert!(!item.skipped_unsupported);
        assert_eq!(item.reclaimed_bytes, payload.len() as u64);
        assert_eq!(fs::read(&dup2).unwrap(), payload);
        #[cfg(unix)]
        assert_ne!(
            inode_id(&dup2),
            keep_ino,
            "Reflink must preserve distinct inode (CoW clone), not hardlink"
        );
    } else {
        assert!(item.skipped_unsupported);
        assert_eq!(reflink_res.skipped_unsupported_count, 1);
        assert_eq!(item.reclaimed_bytes, 0);
        assert!(
            item.error
                .as_deref()
                .unwrap_or_default()
                .contains("--action hardlink"),
            "expected explicit hardlink hint in error: {:?}",
            item.error
        );
        #[cfg(unix)]
        assert_eq!(
            inode_id(&dup2),
            dup2_ino_before,
            "Unsupported Reflink must NEVER silently hardlink"
        );
    }

    // 4. Symlink target & keep-self refusal
    #[cfg(unix)]
    {
        let link_path = dir.path().join("sym.bin");
        std::os::unix::fs::symlink(&keep, &link_path).unwrap();
        let sym_res = deduplicate_group_zero_loss(
            &keep,
            &[link_path, keep.clone()],
            DedupeAction::Hardlink,
            false,
        );
        assert_eq!(sym_res.failed_count, 2);
        assert_eq!(sym_res.succeeded_count, 0);
    }

    // 5. Trash dry_run validates, while live Trash in analyzer safely reports skipped_unsupported
    let trash_dry = deduplicate_group_zero_loss(
        &keep,
        std::slice::from_ref(&dup2),
        DedupeAction::Trash,
        true,
    );
    assert_eq!(trash_dry.succeeded_count, 1);
    assert_eq!(trash_dry.total_reclaimed_bytes, payload.len() as u64);
    assert!(dup2.exists());

    let trash_live = deduplicate_group_zero_loss(
        &keep,
        std::slice::from_ref(&dup2),
        DedupeAction::Trash,
        false,
    );
    assert_eq!(trash_live.skipped_unsupported_count, 1);
    assert!(dup2.exists());

    // 6. FIEMAP helper returns cleanly without error
    if let Some(off) = query_file_physical_offset(&keep) {
        assert!(off < u64::MAX);
    }
}

// ---------------------------------------------------------------------------
// F02 — Cloud Placeholder Guard Baseline Smoke Check
// ---------------------------------------------------------------------------

#[test]
fn f02_cloud_guard_scanners_handle_local_files_cleanly() {
    let dir = tempdir().unwrap();
    let a = dir.path().join("a.bin");
    let b = dir.path().join("b.bin");
    write_file(&a, &vec![7u8; 8192]);
    write_file(&b, &vec![7u8; 8192]);

    let cancel = CancellationToken::new();
    let (tree, cloud_stats) = scan_disk_tree_with_cloud_stats(dir.path(), None, &cancel).unwrap();
    assert_eq!(cloud_stats.placeholder_files, 0);
    assert_eq!(cloud_stats.placeholder_apparent_bytes, 0);
    assert_eq!(tree.file_count, 2);
    assert_eq!(tree.apparent_bytes, 16384);

    let dupes = find_duplicates(dir.path(), 1, &cancel).unwrap();
    assert_eq!(dupes.groups.len(), 1);
    assert_eq!(dupes.total_wasted_bytes, 8192);

    let media = find_media_duplicates(dir.path(), 5, false, None, &cancel).unwrap();
    assert_eq!(media.scanned_images, 0);

    let broken = find_broken_and_mismatched_files(dir.path(), true, &cancel).unwrap();
    assert_eq!(broken.scanned_files, 2);
}

// ---------------------------------------------------------------------------
// F04 — Exportable Disk Tree Snapshots (ncdu JSON) & Temporal Diff
// ---------------------------------------------------------------------------

fn sample_tree(root_path: &Path, files: &[(&str, u64)], extra_dir_bytes: u64) -> DiskTreeNode {
    let ts = DateTime::<Utc>::from_timestamp(1_700_000_000, 0);
    let mut children = Vec::new();
    let mut total_size = extra_dir_bytes;
    let mut total_app = extra_dir_bytes;
    for (name, sz) in files {
        total_size += *sz;
        total_app += *sz;
        children.push(DiskTreeNode {
            name: (*name).to_string(),
            path: root_path.join(name),
            size_bytes: *sz,
            apparent_bytes: *sz,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: ts,
            children: Vec::new(),
        });
    }
    let sub = DiskTreeNode {
        name: "sub".to_string(),
        path: root_path.join("sub"),
        size_bytes: extra_dir_bytes,
        apparent_bytes: extra_dir_bytes,
        file_count: u64::from(extra_dir_bytes > 0),
        dir_count: 0,
        is_dir: true,
        modified_at: ts,
        children: Vec::new(),
    };
    children.push(sub);
    children.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.name.cmp(&b.name))
    });

    DiskTreeNode {
        name: root_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("root")
            .to_string(),
        path: root_path.to_path_buf(),
        size_bytes: total_size,
        apparent_bytes: total_app,
        file_count: files.len() as u64,
        dir_count: 1,
        is_dir: true,
        modified_at: ts,
        children,
    }
}

#[test]
fn f04_ncdu_export_import_roundtrip_and_security_bounds() {
    let root = PathBuf::from("/tmp/broomie-snap");
    let tree = sample_tree(&root, &[("alpha.bin", 4096), ("beta.log", 512)], 2048);

    let mut out = Vec::new();
    export_ncdu_json(&tree, &mut out).unwrap();

    // Verify ncdu 1.x/2.x header envelope
    let raw_json: Value = serde_json::from_slice(&out).unwrap();
    let arr = raw_json.as_array().unwrap();
    assert_eq!(arr[0], 1);
    assert_eq!(arr[1], 0);
    assert_eq!(arr[2]["progname"], "broomie");

    // Roundtrip import
    let imported = import_ncdu_json(&mut Cursor::new(&out)).unwrap();
    assert_eq!(imported.path, tree.path);
    assert_eq!(imported.size_bytes, tree.size_bytes);
    assert_eq!(imported.apparent_bytes, tree.apparent_bytes);
    assert_eq!(imported.dir_count, 1);
    assert_eq!(imported.children.len(), 3);
    assert_eq!(imported.children[0].name, "alpha.bin");
    assert_eq!(imported.children[0].size_bytes, 4096);
    assert_eq!(imported.children[1].name, "sub");
    assert_eq!(imported.children[1].size_bytes, 2048);

    // Reject path traversal inside ncdu child entry names
    let traversal = br#"[1,0,{"progname":"ncdu"},[{"name":"/tmp/root"},{"name":"../../etc/passwd","asize":10,"dsize":10}]]"#;
    assert!(import_ncdu_json(&mut Cursor::new(traversal)).is_err());

    // Reject unsupported ncdu major version
    let bad_ver = br#"[2,0,{"progname":"ncdu"},[{"name":"/tmp/root"}]]"#;
    assert!(import_ncdu_json(&mut Cursor::new(bad_ver)).is_err());

    // Reject deeply nested malicious JSON exceeding depth limit
    let mut deep = String::from(r#"[1,0,{"progname":"ncdu"},"#);
    for i in 0..140 {
        deep.push_str(&format!(r#"[{{"name":"d{i}"}},"#));
    }
    deep.push_str(r#"{"name":"leaf","asize":1,"dsize":1}"#);
    for _ in 0..140 {
        deep.push(']');
    }
    deep.push(']');
    assert!(import_ncdu_json(&mut Cursor::new(deep.as_bytes())).is_err());
}

#[test]
fn f04_diff_disk_snapshots_tracks_growth_shrink_added_removed() {
    let before = sample_tree(
        Path::new("/snap/before"),
        &[
            ("grew.dat", 1000),
            ("shrunk.dat", 5000),
            ("removed.dat", 2500),
        ],
        0,
    );
    let after = sample_tree(
        Path::new("/snap/after"),
        &[
            ("grew.dat", 9000),
            ("shrunk.dat", 1000),
            ("added.dat", 3000),
        ],
        0,
    );

    let diff = diff_disk_snapshots(&before, &after, 5);
    assert_eq!(diff.before_total_bytes, 8500);
    assert_eq!(diff.after_total_bytes, 13000);
    assert_eq!(diff.net_delta_bytes, 4500);

    assert_eq!(diff.top_grew.len(), 2);
    assert_eq!(diff.top_grew[0].relative_path, "grew.dat");
    assert_eq!(diff.top_grew[0].delta_bytes, 8000);
    assert_eq!(diff.top_grew[1].relative_path, "added.dat");
    assert_eq!(diff.top_grew[1].delta_bytes, 3000);

    assert_eq!(diff.top_shrunk.len(), 2);
    assert_eq!(diff.top_shrunk[0].relative_path, "shrunk.dat");
    assert_eq!(diff.top_shrunk[0].delta_bytes, -4000);
    assert_eq!(diff.top_shrunk[1].relative_path, "removed.dat");
    assert_eq!(diff.top_shrunk[1].delta_bytes, -2500);

    assert_eq!(diff.added_paths.len(), 1);
    assert_eq!(diff.added_paths[0].relative_path, "added.dat");
    assert_eq!(diff.removed_paths.len(), 1);
    assert_eq!(diff.removed_paths[0].relative_path, "removed.dat");
}

// ---------------------------------------------------------------------------
// F09 — Windows Silent Uninstaller, Registry Backup, Forced Uninstall & Reset
// ---------------------------------------------------------------------------

#[test]
fn f09_windows_silent_uninstall_plans_detect_all_frameworks_and_reg_backup() {
    // 1. MSI
    let msi_app = InstalledApp {
        name: "Acme MSI Tool".to_string(),
        identifier: "{12345678-1234-1234-1234-1234567890AB}".to_string(),
        version: Some("1.0".to_string()),
        install_path: None,
        estimated_size_bytes: None,
        installed_at: None,
        source: AppSource::WindowsUninstall,
        icon_path: None,
    };
    let msi_plan = infer_windows_silent_uninstall_plan(&msi_app).unwrap();
    assert_eq!(msi_plan.framework, "MSI");
    assert_eq!(msi_plan.program, "msiexec.exe");
    assert_eq!(
        msi_plan.args,
        vec![
            "/X{12345678-1234-1234-1234-1234567890AB}",
            "/qn",
            "/norestart"
        ]
    );
    assert!(!msi_plan.is_uwp_msix);
    assert!(msi_plan.reg_backup_key.is_some());

    // 2. Inno Setup
    let inno_app = InstalledApp {
        name: "Acme Inno".to_string(),
        identifier: "AcmeInno_is1".to_string(),
        version: None,
        install_path: Some(PathBuf::from(r"C:\Program Files\AcmeInno")),
        estimated_size_bytes: None,
        installed_at: None,
        source: AppSource::WindowsUninstall,
        icon_path: None,
    };
    let inno_plan = infer_windows_silent_uninstall_plan(&inno_app).unwrap();
    assert_eq!(inno_plan.framework, "Inno Setup");
    assert_eq!(inno_plan.program, r"C:\Program Files\AcmeInno\unins000.exe");
    assert_eq!(
        inno_plan.args,
        vec!["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
    );

    // 3. NSIS
    let nsis_plan = parse_windows_silent_uninstall_plan(
        "AcmeNSIS",
        Some(r#""C:\Program Files\AcmeNSIS\Uninstall.exe""#),
        None,
        Some(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeNSIS"),
        None,
    )
    .unwrap();
    assert_eq!(nsis_plan.framework, "NSIS");
    assert_eq!(
        nsis_plan.program,
        r"C:\Program Files\AcmeNSIS\Uninstall.exe"
    );
    assert_eq!(nsis_plan.args, vec!["/S"]);

    // 4. InstallShield
    let is_plan = parse_windows_silent_uninstall_plan(
        "AcmeIS",
        Some(r#""C:\Program Files (x86)\InstallShield Installation Information\{AAAA}\setup.exe" -uninst"#),
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(is_plan.framework, "InstallShield");
    assert!(is_plan.args.contains(&"/s".to_string()));

    // 5. WiX / Burn
    let wix_plan = parse_windows_silent_uninstall_plan(
        "AcmeWix",
        Some(r#""C:\ProgramData\Package Cache\{BBBB}\AcmeBundle.exe" /uninstall"#),
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(wix_plan.framework, "WiX/Burn");
    assert_eq!(wix_plan.args, vec!["/uninstall", "/quiet", "/norestart"]);

    // 6. UWP / MSIX
    let msix_app = InstalledApp {
        name: "Calculator".to_string(),
        identifier: "Microsoft.WindowsCalculator_11.2401.0.0_x64__8wekyb3d8bbwe".to_string(),
        version: Some("11.2401.0.0".to_string()),
        install_path: None,
        estimated_size_bytes: None,
        installed_at: None,
        source: AppSource::WindowsUninstall,
        icon_path: None,
    };
    let msix_plan = infer_windows_silent_uninstall_plan(&msix_app).unwrap();
    assert!(msix_plan.is_uwp_msix);
    assert_eq!(msix_plan.framework, "UWP/MSIX");
    assert_eq!(msix_plan.program, "powershell.exe");
    assert!(
        msix_plan
            .args
            .last()
            .unwrap()
            .contains("Remove-AppxPackage")
    );
    assert!(msix_plan.reg_backup_key.is_none());

    // 7. Registry backup command helper
    let (prog, args) = build_windows_reg_backup_command(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Acme",
        Path::new(r"C:\Temp\acme.reg"),
    )
    .unwrap();
    assert_eq!(prog, "reg.exe");
    assert_eq!(
        args,
        vec![
            "export",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Acme",
            r"C:\Temp\acme.reg",
            "/y"
        ]
    );
    assert!(build_windows_reg_backup_command(r"HKLM\Bad & calc", Path::new("out.reg")).is_none());
    assert!(build_windows_reg_backup_command(r"INVALID\Key", Path::new("out.reg")).is_none());
}

#[test]
fn f09_forced_uninstall_and_app_factory_reset_remnants() {
    let tmp = tempdir().unwrap();
    let paths = test_paths(tmp.path());

    // Synthetic app install + user prefs/caches/savedstate + personal user docs/sqlite
    let app_bundle = tmp.path().join("Applications/DemoStudio.app");
    write_file(&app_bundle.join("Contents/MacOS/DemoStudio"), b"binary");

    let prefs = tmp.path().join(".config/demostudio/settings.json");
    let cache = tmp.path().join(".cache/demostudio/shader.bin");
    let state = tmp.path().join(".local/state/demostudio/window.state");
    let saved_state = tmp
        .path()
        .join("Library/Saved Application State/com.acme.demostudio.savedState/data.plist");
    let personal_db = tmp
        .path()
        .join("Library/Application Support/DemoStudio/projects.sqlite");
    let personal_doc = tmp.path().join("Documents/DemoStudio/thesis.txt");
    let launch_agent = tmp
        .path()
        .join("Library/LaunchAgents/com.acme.demostudio.plist");

    write_file(&prefs, b"{}");
    write_file(&cache, b"cachedata");
    write_file(&state, b"state");
    write_file(&saved_state, b"saved");
    write_file(&personal_db, b"SQLite format 3\0");
    write_file(&personal_doc, b"my thesis");
    write_file(&launch_agent, b"<plist/>");

    let app = InstalledApp {
        name: "DemoStudio".to_string(),
        identifier: "com.acme.demostudio".to_string(),
        version: Some("2.0".to_string()),
        install_path: Some(app_bundle.clone()),
        estimated_size_bytes: None,
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };

    // Factory reset: ONLY Preferences/Caches/State/SavedState, NEVER binary/bundle/docs/sqlite/LaunchAgent
    let reset_remnants = find_app_factory_reset_remnants(&app, &paths);
    let reset_paths: Vec<&Path> = reset_remnants.iter().map(|r| r.path.as_path()).collect();
    assert!(reset_paths.contains(&tmp.path().join(".config/demostudio").as_path()));
    assert!(reset_paths.contains(&tmp.path().join(".cache/demostudio").as_path()));
    assert!(reset_paths.contains(&tmp.path().join(".local/state/demostudio").as_path()));
    assert!(
        reset_paths.contains(
            &tmp.path()
                .join("Library/Saved Application State/com.acme.demostudio.savedState")
                .as_path()
        )
    );
    assert!(!reset_paths.contains(&app_bundle.as_path()));
    assert!(!reset_paths.contains(&personal_doc.as_path()));
    assert!(
        !reset_paths.contains(
            &tmp.path()
                .join("Library/Application Support/DemoStudio")
                .as_path()
        ),
        "personal sqlite app data must be excluded from factory reset"
    );
    assert!(
        !reset_paths.contains(&launch_agent.as_path()),
        "LaunchAgent must be excluded from factory reset"
    );

    // Forced uninstall by folder includes the target bundle itself plus leftover remnants
    let forced = find_forced_uninstall_remnants(&app_bundle, &paths, &[]);
    let forced_paths: Vec<&Path> = forced.iter().map(|r| r.path.as_path()).collect();
    assert!(forced_paths.contains(&app_bundle.as_path()));
    assert!(forced_paths.contains(&tmp.path().join(".cache/demostudio").as_path()));
    assert!(forced_paths.contains(&tmp.path().join(".config/demostudio").as_path()));

    // Forced uninstall refuses protected home/root directories
    let forced_home = find_forced_uninstall_remnants(tmp.path(), &paths, &[]);
    assert!(forced_home.iter().all(|r| r.path != tmp.path()));
    let _: Vec<AppRemnant> = forced_home;
}

// ---------------------------------------------------------------------------
// F14 — Cross-Browser Extensions Inspector
// ---------------------------------------------------------------------------

#[test]
fn f14_list_browser_extensions_parses_chromium_locales_gecko_and_safari() {
    let tmp = tempdir().unwrap();
    let paths = test_paths(tmp.path());

    // 1. Chrome extension with __MSG_extName__ + MV3 host_permissions + high-risk flags
    let chrome_profile = tmp.path().join(".config/google-chrome/Default");
    let chrome_ext_ver = chrome_profile.join("Extensions/abcdefghijklmnop/1.2.3");
    write_file(
        &chrome_ext_ver.join("manifest.json"),
        br#"{
            "manifest_version": 3,
            "name": "__MSG_extName__",
            "description": "__MSG_extDesc__",
            "version": "1.2.3",
            "default_locale": "en",
            "permissions": ["cookies", "tabs", "storage"],
            "host_permissions": ["<all_urls>", "https://example.com/*"]
        }"#,
    );
    write_file(
        &chrome_ext_ver.join("_locales/en/messages.json"),
        br#"{
            "extname": {"message": "Super Cookie Inspector"},
            "extDesc": {"message": "Inspects cookies across tabs"}
        }"#,
    );
    write_file(
        &chrome_profile.join("Preferences"),
        br#"{"extensions":{"settings":{"abcdefghijklmnop":{"state":1}}}}"#,
    );

    // 2. Edge MV2 extension (older + newer version; disabled in Preferences)
    let edge_profile = tmp
        .path()
        .join("AppData/Local/Microsoft/Edge/User Data/Profile 1");
    write_file(
        &edge_profile.join("Extensions/edgeext123/1.0.0/manifest.json"),
        br#"{"name": "Old Edge Ext", "version": "1.0.0", "permissions": ["storage"]}"#,
    );
    write_file(
        &edge_profile.join("Extensions/edgeext123/2.0.0/manifest.json"),
        br#"{"name": "New Edge Ext", "version": "2.0.0", "permissions": ["webRequest", "webRequestBlocking", "debugger", "*://*/*"]}"#,
    );
    write_file(
        &edge_profile.join("Preferences"),
        br#"{"extensions":{"settings":{"edgeext123":{"state":0}}}}"#,
    );

    // 3. Firefox extensions.json (includes built-in that MUST be skipped + real user extension)
    let ff_profile = tmp.path().join(".mozilla/firefox/abcd1234.default-release");
    let xpi_path = ff_profile.join("extensions/ublock@example.org.xpi");
    write_file(&xpi_path, b"PK\x03\x04dummy-xpi-bytes");
    let ff_json = serde_json::json!({
        "addons": [
            {
                "id": "doh-rollout@mozilla.org",
                "location": "app-builtin",
                "version": "2.0.0",
                "active": true,
                "defaultLocale": { "name": "DoH Rollout" }
            },
            {
                "id": "screenshots@mozilla.org",
                "location": "app-system-defaults",
                "version": "39.0.0",
                "active": true,
                "defaultLocale": { "name": "Firefox Screenshots" }
            },
            {
                "id": "ublock@example.org",
                "location": "app-profile",
                "version": "1.57.0",
                "active": true,
                "path": xpi_path.to_string_lossy(),
                "defaultLocale": {
                    "name": "uBlock Test",
                    "description": "Content blocker"
                },
                "userPermissions": {
                    "permissions": ["webRequest", "nativeMessaging", "history", "proxy"],
                    "origins": ["<all_urls>"]
                }
            }
        ]
    });
    write_file(
        &ff_profile.join("extensions.json"),
        serde_json::to_vec(&ff_json).unwrap().as_slice(),
    );

    // 4. Safari .appex Web Extension under ~/Applications
    let safari_appex = tmp
        .path()
        .join("Applications/DarkMode.app/Contents/PlugIns/DarkModeExt.appex");
    write_file(
        &safari_appex.join("Contents/Info.plist"),
        br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleIdentifier</key><string>com.acme.darkmode.safari</string>
    <key>CFBundleDisplayName</key><string>Dark Mode Safari</string>
    <key>CFBundleShortVersionString</key><string>3.1</string>
    <key>NSExtension</key><dict>
        <key>NSExtensionPointIdentifier</key><string>com.apple.Safari.web-extension</string>
    </dict>
</dict></plist>"#,
    );
    write_file(
        &safari_appex.join("Contents/Resources/manifest.json"),
        br#"{"name":"Dark Mode Safari","version":"3.1","permissions":["tabs"],"host_permissions":["*://*/*"]}"#,
    );

    let exts = list_browser_extensions(&paths);
    assert_eq!(exts.len(), 4, "got extensions: {exts:?}");

    let chrome = exts.iter().find(|e| e.browser == "Chrome").unwrap();
    assert_eq!(chrome.name, "Super Cookie Inspector");
    assert_eq!(
        chrome.description.as_deref(),
        Some("Inspects cookies across tabs")
    );
    assert_eq!(chrome.enabled, Some(true));
    assert!(chrome.risk_flags.contains(&"cookies".to_string()));
    assert!(chrome.risk_flags.contains(&"tabs".to_string()));
    assert!(chrome.risk_flags.contains(&"<all_urls>".to_string()));
    assert!(chrome.size_bytes > 0);

    let edge = exts.iter().find(|e| e.browser == "Edge").unwrap();
    assert_eq!(edge.name, "New Edge Ext");
    assert_eq!(edge.version, "2.0.0");
    assert_eq!(edge.enabled, Some(false));
    assert!(edge.risk_flags.contains(&"webRequest".to_string()));
    assert!(edge.risk_flags.contains(&"webRequestBlocking".to_string()));
    assert!(edge.risk_flags.contains(&"debugger".to_string()));
    assert!(edge.risk_flags.contains(&"*://*/*".to_string()));

    let ff = exts.iter().find(|e| e.browser == "Firefox").unwrap();
    assert_eq!(ff.id, "ublock@example.org");
    assert_eq!(ff.name, "uBlock Test");
    assert_eq!(ff.enabled, Some(true));
    assert!(ff.risk_flags.contains(&"nativeMessaging".to_string()));
    assert!(ff.risk_flags.contains(&"history".to_string()));
    assert!(ff.risk_flags.contains(&"proxy".to_string()));
    assert!(ff.risk_flags.contains(&"<all_urls>".to_string()));

    let safari = exts.iter().find(|e| e.browser == "Safari").unwrap();
    assert_eq!(safari.id, "com.acme.darkmode.safari");
    assert_eq!(safari.name, "Dark Mode Safari");
    assert_eq!(safari.version, "3.1");
    assert!(safari.risk_flags.contains(&"tabs".to_string()));
    assert!(safari.risk_flags.contains(&"*://*/*".to_string()));
}
