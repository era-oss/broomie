#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, FileTimes};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use broomie_cleaners::dev::OtherLangsDevCleaner;
use broomie_cleaners::{
    CleanMethod, CleanerCategory, CleanerModule, CleanerRegistry, CommunityRulePackManifest,
    CreativeStudioCleaner, GamingSandboxesCleaner, K8sHomelabCleaner, RiskLevel, RuleCleanMethod,
    RuleCleaner, RuleDefinition, ScanContext, SteamCompatdataGuardStatus,
    build_coresimulator_unavailable_runtime_items, collect_linux_extra_distro_candidates_with,
    collect_macports_candidates_in, collect_scoop_old_version_candidates,
    collect_windows_patchcache_candidate, execute_safe_truncate, import_cleanerml_xml,
    is_rotated_log_filename, load_rules, parse_crictl_images_json, parse_incus_images_json,
    parse_simctl_runtime_list_json, scan_arr_logs_and_backups, scan_home_assistant_recorder_dbs,
    scan_rotated_proxy_logs_in, scan_steam_gaming_inventory_with_roots,
    scan_uninstalled_flatpak_app_orphans,
};
// Reached only from `#[cfg(unix)]` tests below; importing them unconditionally breaks the
// Windows clippy run with `unused_imports` denied.
#[cfg(unix)]
use broomie_cleaners::{
    NixGcRootPinKind, scan_disabled_snap_revisions, scan_nix_gcroot_pins_with_roots,
};
use broomie_platform::crypto_sign::{Ed25519Keypair, MinisignPublicKey, sign_bytes};
use broomie_platform::{
    LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
    sha256_hex,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn test_profile(os: OsKind) -> PlatformProfile {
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

fn make_ctx<'a>(
    profile: &'a PlatformProfile,
    paths: &'a StandardPaths,
    inspector: &'a MockProcessBackend,
) -> ScanContext<'a> {
    ScanContext {
        profile,
        paths,
        inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    }
}

/// Opens a handle able to set timestamps on both files and directories.
///
/// `set_times` needs ownership (or write permission) but not write *data* access, so a read-only
/// handle is enough on POSIX. Windows instead requires the handle to carry
/// `FILE_WRITE_ATTRIBUTES`, and directories additionally need `FILE_FLAG_BACKUP_SEMANTICS`.
fn open_for_times(path: &std::path::Path) -> fs::File {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let meta = fs::metadata(path).unwrap();
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(path, perms).unwrap();
        }
        fs::OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap()
    }
    #[cfg(not(windows))]
    {
        fs::File::open(path).unwrap()
    }
}

fn set_mtime_days_ago(path: &std::path::Path, days_ago: u64) {
    let ts = SystemTime::now() - Duration::from_secs(days_ago * 86_400 + 60);
    let f = open_for_times(path);
    f.set_times(FileTimes::new().set_modified(ts)).unwrap();
}

fn build_minisig_for_test(
    keypair: &Ed25519Keypair,
    key_id: [u8; 8],
    message: &[u8],
    trusted_comment: &str,
) -> (String, String) {
    use broomie_platform::crypto_sign::encode_base64;

    let sig = keypair.sign(message);
    let mut sig_blob = Vec::with_capacity(2 + 8 + 64);
    sig_blob.extend_from_slice(b"Ed");
    sig_blob.extend_from_slice(&key_id);
    sig_blob.extend_from_slice(sig.as_bytes());

    let mut global_msg = Vec::with_capacity(64 + trusted_comment.len());
    global_msg.extend_from_slice(sig.as_bytes());
    global_msg.extend_from_slice(trusted_comment.as_bytes());
    let global_sig = keypair.sign(&global_msg);

    let minisig_doc = format!(
        "untrusted comment: signature from broomie test\n{}\ntrusted comment: {trusted_comment}\n{}\n",
        encode_base64(&sig_blob),
        global_sig.to_base64(),
    );

    let pk = MinisignPublicKey::from_parts(key_id, keypair.public_key());
    (minisig_doc, pk.to_minisign_string())
}

// ---------------------------------------------------------------------------
// 1. Rule Schema v2 + CleanerML vacuum/truncate + Regex/GlobSet
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rule_schema_v2_age_size_lru_regex_globset_and_clean_methods() {
    let tmp = TempDir::new().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let profile = test_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let inspector = MockProcessBackend::default();
    let ctx = make_ctx(&profile, &paths, &inspector);
    let cancel = CancellationToken::new();

    // 1A. min_age_days + min_size_bytes + include_regex + exclude_regex + live glob_set
    let age_dir = tmp.path().join(".cache/v2_age");
    fs::create_dir_all(&age_dir).unwrap();
    let old_big = age_dir.join("log_01.tmp");
    let old_small = age_dir.join("log_02.tmp");
    let fresh_big = age_dir.join("log_03.tmp");
    let excluded_rx = age_dir.join("keep_04.tmp");
    fs::write(&old_big, vec![b'a'; 32_768]).unwrap();
    fs::write(&old_small, vec![b'b'; 64]).unwrap();
    fs::write(&fresh_big, vec![b'c'; 32_768]).unwrap();
    fs::write(&excluded_rx, vec![b'd'; 32_768]).unwrap();
    set_mtime_days_ago(&old_big, 10);
    set_mtime_days_ago(&old_small, 10);
    set_mtime_days_ago(&excluded_rx, 10);

    let toml_v2 = r#"
id = "test.rulev2_filters"
name = "Rule v2 Filters"
description = "Tests min_age_days, min_size_bytes, include_regex, exclude_regex, and glob_set"
category = "App"
risk = "Safe"

[[targets]]
label = "Old Large Temp Logs"
paths = ["~/.cache/v2_age/*.tmp"]
min_age_days = 7
min_size_bytes = 16384
include_regex = "^(log|keep)_[0-9]+\\.tmp$"
exclude_regex = "^keep_"
"#;
    let rule = RuleDefinition::from_toml_str(toml_v2).unwrap();
    let items = RuleCleaner::new(rule).scan(&ctx, &cancel).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].path, old_big);

    // 1B. keep_latest_n + max_total_bytes LRU trimming
    let lru_dir = tmp.path().join(".cache/v2_lru");
    fs::create_dir_all(&lru_dir).unwrap();
    let mut created = Vec::new();
    for (idx, days_ago) in [(1, 1u64), (2, 2), (3, 3), (4, 4), (5, 5)] {
        let f = lru_dir.join(format!("snap_{idx}.bin"));
        fs::write(&f, vec![b'x'; 16_384]).unwrap();
        set_mtime_days_ago(&f, days_ago);
        created.push(f);
    }
    let lru_toml = r#"
id = "test.rulev2_lru"
name = "Rule v2 LRU"
description = "Tests keep_latest_n and max_total_bytes"
category = "App"
risk = "Safe"

[[targets]]
label = "LRU Snapshots"
paths = ["~/.cache/v2_lru/*.bin"]
keep_latest_n = 1
max_total_bytes = 40000
"#;
    // Newest 1 is kept by keep_latest_n (1000B); 2nd newest fits under 2500B (2000B <= 2500B);
    // 3rd newest (3000B > 2500B) and older (items 3, 4, 5) must be emitted for cleanup.
    let lru_rule = RuleDefinition::from_toml_str(lru_toml).unwrap();
    let lru_items = RuleCleaner::new(lru_rule)
        .scan(&ctx, &cancel)
        .await
        .unwrap();
    let cleaned_paths: Vec<PathBuf> = lru_items.iter().map(|i| i.path.clone()).collect();
    assert_eq!(cleaned_paths.len(), 3);
    assert!(!cleaned_paths.contains(&created[0]));
    assert!(!cleaned_paths.contains(&created[1]));
    assert!(cleaned_paths.contains(&created[2]));
    assert!(cleaned_paths.contains(&created[3]));
    assert!(cleaned_paths.contains(&created[4]));

    // 1C. clean_method = SqliteVacuum and Truncate + execute_safe_truncate
    let db_dir = tmp.path().join(".cache/v2_methods");
    fs::create_dir_all(&db_dir).unwrap();
    let db_path = db_dir.join("app.sqlite");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch("CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('hello');")
        .unwrap();
    drop(conn);
    let non_db = db_dir.join("fake.sqlite");
    fs::write(&non_db, b"not-a-sqlite-header").unwrap();
    let trunc_file = db_dir.join("huge.log");
    fs::write(&trunc_file, vec![b'z'; 4096]).unwrap();

    let method_toml = r#"
id = "test.rulev2_methods"
name = "Rule v2 Methods"
description = "Tests SqliteVacuum and Truncate"
category = "App"
risk = "Safe"

[[targets]]
label = "Vacuum DB"
paths = ["~/.cache/v2_methods/*.sqlite"]
clean_method = "SqliteVacuum"

[[targets]]
label = "Truncate Log"
paths = ["~/.cache/v2_methods/huge.log"]
clean_method = "Truncate"
"#;
    let m_rule = RuleDefinition::from_toml_str(method_toml).unwrap();
    let m_items = RuleCleaner::new(m_rule).scan(&ctx, &cancel).await.unwrap();
    assert_eq!(m_items.len(), 2);
    let vac = m_items.iter().find(|i| i.path == db_path).unwrap();
    assert_eq!(vac.method, CleanMethod::SqliteVacuum);
    let trunc = m_items.iter().find(|i| i.path == trunc_file).unwrap();
    assert_eq!(trunc.method, CleanMethod::FileDelete);
    assert!(trunc.risk >= RiskLevel::Moderate);
    assert!(!trunc.selected_by_default);
    assert!(trunc.notes.as_deref().unwrap_or("").contains("Truncate"));

    let prev = execute_safe_truncate(&trunc_file).unwrap();
    assert_eq!(prev, 4096);
    assert_eq!(fs::metadata(&trunc_file).unwrap().len(), 0);

    // Invalid regex rejected fail-closed
    let bad_regex_toml = r#"
id = "test.bad_regex"
name = "Bad Regex"
description = "Invalid regex"
category = "App"
risk = "Safe"

[[targets]]
label = "Invalid"
paths = ["~/.cache/foo"]
include_regex = "[z-a]"
"#;
    assert!(RuleDefinition::from_toml_str(bad_regex_toml).is_err());
}

#[test]
fn cleanerml_supports_vacuum_and_truncate_with_safe_metadata() {
    let xml = r#"
<cleaner id="media_app">
  <label>Media App</label>
  <option id="db">
    <label>Database</label>
    <action command="vacuum" path="~/.cache/media_app/index.db"/>
  </option>
  <option id="logs">
    <label>Logs</label>
    <action command="truncate" path="~/.cache/media_app/debug.log"/>
  </option>
</cleaner>
"#;
    let report = import_cleanerml_xml("test.xml", xml);
    assert!(
        report.rejected_entries.is_empty(),
        "{:?}",
        report.rejected_entries
    );
    assert_eq!(report.imported_rules.len(), 1);
    let rule = &report.imported_rules[0];
    assert_eq!(rule.targets.len(), 2);
    assert_eq!(
        rule.targets[0].clean_method,
        Some(RuleCleanMethod::SqliteVacuum)
    );
    assert!(rule.targets[0].files_only);
    assert_eq!(
        rule.targets[1].clean_method,
        Some(RuleCleanMethod::Truncate)
    );
    assert!(rule.targets[1].files_only);
    assert_eq!(rule.targets[1].risk, Some(RiskLevel::Moderate));
}

// ---------------------------------------------------------------------------
// 2. Ed25519 & Minisign Signed Community Rule Pack Verification
// ---------------------------------------------------------------------------

#[test]
fn signed_community_rule_pack_verifies_ed25519_and_minisign_fail_closed() {
    let keypair = Ed25519Keypair::from_seed_bytes([0x42; 32]);
    let pk_hex = keypair.public_key().to_hex();

    let safe_pack = br#"
[[rules]]
id = "community.test_app"
name = "Test App Cache"
description = "Cache for Test App"
category = "App"
risk = "Safe"

[[rules.targets]]
label = "Cache Dir"
paths = ["~/.cache/test_community_app"]
risk = "Safe"
"#;
    let manifest = CommunityRulePackManifest {
        id: "pack-1".to_string(),
        name: "Test Pack".to_string(),
        version: "1.0.0".to_string(),
        author: "Community".to_string(),
        license: "MIT".to_string(),
        rules_count: 1,
        sha256: sha256_hex(safe_pack),
    };
    let sig_hex = sign_bytes(&keypair, safe_pack).to_hex();

    // Valid Ed25519 signature succeeds and hard-caps Safe -> Caution
    let verified = manifest
        .verify_signed_community_rule_pack(safe_pack, &sig_hex, &pk_hex)
        .expect("valid Ed25519 pack must verify");
    assert_eq!(verified.rules.len(), 1);
    assert_eq!(verified.rules[0].risk, RiskLevel::Caution);
    assert_eq!(verified.rules[0].targets[0].risk, Some(RiskLevel::Caution));

    // Valid Minisign signature succeeds too
    let (minisig_doc, minisig_pk) = build_minisig_for_test(
        &keypair,
        [1, 2, 3, 4, 5, 6, 7, 8],
        safe_pack,
        "community-pack-v1",
    );
    let verified_mini = manifest
        .verify_signed_community_rule_pack(safe_pack, &minisig_doc, &minisig_pk)
        .expect("valid Minisign pack must verify");
    assert_eq!(
        verified_mini.minisign_trusted_comment.as_deref(),
        Some("community-pack-v1")
    );
    assert_eq!(verified_mini.rules[0].risk, RiskLevel::Caution);

    // Tampered payload rejected (fail-closed)
    let mut tampered = safe_pack.to_vec();
    tampered.extend_from_slice(b"\n# tampered");
    assert!(
        manifest
            .verify_signed_community_rule_pack(&tampered, &sig_hex, &pk_hex)
            .is_err()
    );

    // Wrong key rejected
    let wrong_kp = Ed25519Keypair::from_seed_bytes([0x99; 32]);
    assert!(
        manifest
            .verify_signed_community_rule_pack(safe_pack, &sig_hex, &wrong_kp.public_key().to_hex())
            .is_err()
    );

    // HighRisk rule rejected even with valid signature!
    let high_risk_pack = br#"
id = "community.high_risk"
name = "HighRisk Rule"
description = "Forbidden HighRisk"
category = "App"
risk = "HighRisk"

[[targets]]
label = "Target"
paths = ["~/.cache/high_risk_demo"]
"#;
    let hr_manifest = CommunityRulePackManifest {
        sha256: sha256_hex(high_risk_pack),
        ..manifest.clone()
    };
    let hr_sig = sign_bytes(&keypair, high_risk_pack).to_hex();
    assert!(
        hr_manifest
            .verify_signed_community_rule_pack(high_risk_pack, &hr_sig, &pk_hex)
            .is_err(),
        "HighRisk must be rejected even if validly signed"
    );

    // Forbidden root (`~/` / `.ssh`) rejected even with valid signature!
    let bad_root_pack = br#"
id = "community.bad_root"
name = "Forbidden Root"
description = "Forbidden"
category = "App"
risk = "Safe"

[[targets]]
label = "SSH"
paths = ["~/.ssh/id_ed25519"]
"#;
    let br_manifest = CommunityRulePackManifest {
        sha256: sha256_hex(bad_root_pack),
        ..manifest
    };
    let br_sig = sign_bytes(&keypair, bad_root_pack).to_hex();
    assert!(
        br_manifest
            .verify_signed_community_rule_pack(bad_root_pack, &br_sig, &pk_hex)
            .is_err(),
        "forbidden root path must be rejected even if validly signed"
    );
}

// ---------------------------------------------------------------------------
// 3. Gaming, Proton Save-Game Guard, Flatpak/Snap, Creative & MobileSync
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gaming_sandboxes_steam_save_guard_flatpak_snap_and_creative_mobilesync() {
    let tmp = TempDir::new().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let profile = test_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::default();
    let ctx = make_ctx(&profile, &paths, &inspector);
    let cancel = CancellationToken::new();

    // Steam setup:
    // - App 100: installed (`appmanifest_100.acf`) -> compatdata MUST NOT be marked orphan
    // - App 200: orphaned WITH unbacked local save -> MUST be protected by save guard
    // - App 300: orphaned WITH no local saves -> cleanable as Caution
    // - App 400: orphaned WITH local save AND Steam Cloud remotecache.vdf -> cleanable as Caution
    let steam_root = tmp.path().join(".local/share/Steam");
    let steamapps = steam_root.join("steamapps");
    fs::create_dir_all(&steamapps).unwrap();
    fs::write(steamapps.join("appmanifest_100.acf"), "\"AppState\" {}").unwrap();

    let shader_100 = steamapps.join("shadercache/100");
    fs::create_dir_all(&shader_100).unwrap();
    fs::write(shader_100.join("shader.bin"), vec![1u8; 1024]).unwrap();

    let cd_100 = steamapps.join("compatdata/100/pfx/drive_c/users/steamuser/Saved Games");
    fs::create_dir_all(&cd_100).unwrap();
    fs::write(cd_100.join("slot1.save"), b"save").unwrap();

    let cd_200 = steamapps.join("compatdata/200/pfx/drive_c/users/steamuser/Saved Games");
    fs::create_dir_all(&cd_200).unwrap();
    fs::write(cd_200.join("campaign.save"), b"local-only-save").unwrap();

    let cd_300 = steamapps.join("compatdata/300/pfx/drive_c/windows");
    fs::create_dir_all(&cd_300).unwrap();
    fs::write(cd_300.join("win.ini"), b"[fonts]\n").unwrap();

    let cd_400 = steamapps.join("compatdata/400/pfx/drive_c/users/steamuser/Documents/MyGame");
    fs::create_dir_all(&cd_400).unwrap();
    fs::write(cd_400.join("cloud.save"), b"cloud-backed").unwrap();
    let ud_400 = steam_root.join("userdata/12345/400");
    fs::create_dir_all(&ud_400).unwrap();
    fs::write(
        ud_400.join("remotecache.vdf"),
        "\"400\" { \"syncstate\" \"1\" }",
    )
    .unwrap();

    let steam_inv =
        scan_steam_gaming_inventory_with_roots(std::slice::from_ref(&steam_root), &cancel).unwrap();
    assert_eq!(steam_inv.installed_appids, vec!["100"]);
    assert_eq!(steam_inv.protected_compatdata.len(), 1);
    assert_eq!(steam_inv.protected_compatdata[0].appid, "200");
    assert!(matches!(
        steam_inv.protected_compatdata[0].guard,
        SteamCompatdataGuardStatus::ProtectedLocalSaves { .. }
    ));

    // Mesa shader cache + Heroic cache
    let mesa = tmp.path().join(".cache/mesa_shader_cache");
    fs::create_dir_all(&mesa).unwrap();
    fs::write(mesa.join("index"), vec![2u8; 512]).unwrap();

    // Flatpak: com.installed.App is installed; org.orphan.App is uninstalled
    let fp_installed = tmp
        .path()
        .join(".local/share/flatpak/app/com.installed.App");
    fs::create_dir_all(&fp_installed).unwrap();
    let var_installed = tmp.path().join(".var/app/com.installed.App/data");
    fs::create_dir_all(&var_installed).unwrap();
    fs::write(var_installed.join("state.db"), vec![3u8; 256]).unwrap();
    let var_orphan = tmp.path().join(".var/app/org.orphan.App/cache");
    fs::create_dir_all(&var_orphan).unwrap();
    fs::write(var_orphan.join("old.bin"), vec![4u8; 256]).unwrap();

    let fp_orphans = scan_uninstalled_flatpak_app_orphans(&paths, None, &cancel).unwrap();
    assert_eq!(fp_orphans.len(), 1);
    assert_eq!(
        fp_orphans[0].path,
        tmp.path().join(".var/app/org.orphan.App")
    );
    assert_eq!(fp_orphans[0].risk, RiskLevel::Caution);

    // Snap: rev 12 is active (`current -> 12`), rev 10 is disabled, `common` preserved
    let snap_pkg = tmp.path().join("snap/firefox");
    fs::create_dir_all(snap_pkg.join("12")).unwrap();
    fs::create_dir_all(snap_pkg.join("10")).unwrap();
    fs::create_dir_all(snap_pkg.join("common")).unwrap();
    fs::write(snap_pkg.join("12/prefs.js"), b"active").unwrap();
    fs::write(snap_pkg.join("10/prefs.js"), b"disabled-old").unwrap();
    fs::write(snap_pkg.join("common/cache.bin"), b"common").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("12", snap_pkg.join("current")).unwrap();

    #[cfg(unix)]
    {
        let snap_items = scan_disabled_snap_revisions(&paths, &cancel).unwrap();
        assert_eq!(snap_items.len(), 1);
        assert_eq!(snap_items[0].path, snap_pkg.join("10"));
        assert_eq!(snap_items[0].risk, RiskLevel::Caution);
    }

    let gaming_items = GamingSandboxesCleaner.scan(&ctx, &cancel).await.unwrap();
    assert!(gaming_items.iter().any(|i| i.path == shader_100));
    assert!(
        gaming_items
            .iter()
            .any(|i| i.path == steamapps.join("compatdata/300"))
    );
    assert!(
        gaming_items
            .iter()
            .any(|i| i.path == steamapps.join("compatdata/400"))
    );
    assert!(
        !gaming_items
            .iter()
            .any(|i| i.path == steamapps.join("compatdata/200"))
    );
    assert!(
        !gaming_items
            .iter()
            .any(|i| i.path == steamapps.join("compatdata/100"))
    );
    assert!(gaming_items.iter().any(|i| i.path == mesa));

    // Creative Studio + executable iOS MobileSync backup
    let resolve_cache = tmp.path().join("Movies/CacheClip");
    fs::create_dir_all(&resolve_cache).unwrap();
    fs::write(resolve_cache.join("clip.dvcc"), vec![5u8; 1024]).unwrap();

    let fcp_render = tmp
        .path()
        .join("Movies/Project.fcpbundle/Event1/Render Files");
    let fcp_orig = tmp
        .path()
        .join("Movies/Project.fcpbundle/Event1/Original Media");
    fs::create_dir_all(&fcp_render).unwrap();
    fs::create_dir_all(&fcp_orig).unwrap();
    fs::write(fcp_render.join("frame.mov"), vec![6u8; 512]).unwrap();
    fs::write(fcp_orig.join("raw.mov"), vec![7u8; 512]).unwrap();

    let backup_dir = tmp
        .path()
        .join("Library/Application Support/MobileSync/Backup/00008110-ABCD");
    fs::create_dir_all(&backup_dir).unwrap();
    fs::write(
        backup_dir.join("Info.plist"),
        "<plist><dict><key>Device Name</key><string>My iPhone</string></dict></plist>",
    )
    .unwrap();
    fs::write(backup_dir.join("Manifest.db"), vec![8u8; 2048]).unwrap();

    let creative_items = CreativeStudioCleaner.scan(&ctx, &cancel).await.unwrap();
    assert!(creative_items.iter().any(|i| i.path == resolve_cache));
    assert!(creative_items.iter().any(|i| i.path == fcp_render));
    assert!(!creative_items.iter().any(|i| i.path == fcp_orig));
    let ios = creative_items
        .iter()
        .find(|i| i.path == backup_dir)
        .expect("iOS MobileSync backup must be emitted");
    assert_eq!(ios.method, CleanMethod::FileDelete);
    assert_eq!(ios.risk, RiskLevel::Caution);
    assert!(!ios.selected_by_default);
    assert!(ios.label.contains("My iPhone"));
    assert!(ios.notes.as_deref().unwrap_or("").contains("CAUTION"));
}

// ---------------------------------------------------------------------------
// 4. Nix GC-Root Attribution, Dev, Distro, CoreSimulator & Homelab/K8s
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn nix_gcroot_attribution_explains_direnv_devenv_devbox_and_dangling_pins() {
    let tmp = TempDir::new().unwrap();
    let store_root = tmp.path().join("nix/store");
    let gcroots_dir = tmp.path().join("nix/var/nix/gcroots/auto");
    fs::create_dir_all(&store_root).unwrap();
    fs::create_dir_all(&gcroots_dir).unwrap();

    let store_a = store_root.join("aaa-devshell");
    let store_b = store_root.join("bbb-devenv");
    fs::create_dir_all(&store_a).unwrap();
    fs::create_dir_all(&store_b).unwrap();
    fs::write(store_a.join("bin"), vec![1u8; 2048]).unwrap();
    fs::write(store_b.join("bin"), vec![2u8; 4096]).unwrap();

    let proj_direnv = tmp.path().join("code/app-one/.direnv");
    fs::create_dir_all(&proj_direnv).unwrap();
    let direnv_pin = proj_direnv.join("flake-profile");
    std::os::unix::fs::symlink(&store_a, &direnv_pin).unwrap();
    std::os::unix::fs::symlink(&direnv_pin, gcroots_dir.join("hash1")).unwrap();

    let proj_devenv = tmp.path().join("code/app-two/.devenv/gc");
    fs::create_dir_all(&proj_devenv).unwrap();
    let devenv_pin = proj_devenv.join("shell");
    std::os::unix::fs::symlink(&store_b, &devenv_pin).unwrap();
    std::os::unix::fs::symlink(&devenv_pin, gcroots_dir.join("hash2")).unwrap();

    let dangling_target = tmp
        .path()
        .join("code/deleted-proj/.devbox/nix/profile/default");
    std::os::unix::fs::symlink(&dangling_target, gcroots_dir.join("hash3")).unwrap();

    let cancel = CancellationToken::new();
    let report = scan_nix_gcroot_pins_with_roots(&gcroots_dir, Some(&store_root), &cancel);
    assert_eq!(report.pins.len(), 3);
    assert_eq!(report.dangling_pins, 1);
    assert!(report.total_pinned_store_bytes >= 6144);
    assert!(
        report
            .pins
            .iter()
            .any(|p| p.pin_kind == NixGcRootPinKind::Direnv
                && p.explanation.contains(".direnv")
                && p.explanation.contains("app-one"))
    );
    assert!(
        report
            .pins
            .iter()
            .any(|p| p.pin_kind == NixGcRootPinKind::Devenv && p.explanation.contains("app-two"))
    );
    assert!(
        report
            .pins
            .iter()
            .any(|p| p.pin_kind == NixGcRootPinKind::Devbox && !p.target_exists)
    );
}

#[tokio::test]
async fn dev_distro_scoop_patchcache_coresimulator_and_k8s_homelab() {
    let tmp = TempDir::new().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let linux_prof = test_profile(OsKind::Linux(LinuxDistro::OpenSuse));
    let mac_prof = test_profile(OsKind::MacOs {
        version: "15.2".into(),
    });
    let win_prof = test_profile(OsKind::Windows {
        build: "22631".into(),
    });
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    // New dev toolchains in OtherLangsDevCleaner
    for rel in [
        ".cache/buck2",
        ".cache/dagger",
        ".cache/sccache",
        ".cache/vcpkg",
        ".conan2/d",
        ".cache/coursier",
        ".cache/cabal",
        ".hex/packages",
        ".julia/compiled",
        ".cache/R/renv",
    ] {
        let dir = tmp.path().join(rel);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("artifact.bin"), vec![1u8; 512]).unwrap();
    }
    let ctx_lin = make_ctx(&linux_prof, &paths, &inspector);
    let dev_items = OtherLangsDevCleaner.scan(&ctx_lin, &cancel).await.unwrap();
    assert!(dev_items.iter().any(|i| i.label.contains("Buck2")));
    assert!(dev_items.iter().any(|i| i.label.contains("Dagger")));
    assert!(dev_items.iter().any(|i| i.label.contains("sccache")));
    assert!(dev_items.iter().any(|i| i.label.contains("vcpkg")));
    assert!(dev_items.iter().any(|i| i.label.contains("Conan")));
    assert!(dev_items.iter().any(|i| i.label.contains("Coursier")));
    assert!(dev_items.iter().any(|i| i.label.contains("Haskell")));
    assert!(dev_items.iter().any(|i| i.label.contains("Elixir")));
    assert!(dev_items.iter().any(|i| i.label.contains("Julia")));
    assert!(dev_items.iter().any(|i| i.label.contains("renv")));

    // Distro caches: zypper, apk, xbps, rpm-ostree, bootc
    let var_cache = tmp.path().join("var_cache");
    for sub in ["zypp/packages", "apk", "xbps", "rpm-ostree", "bootc"] {
        fs::create_dir_all(var_cache.join(sub)).unwrap();
    }
    let distro_cands = collect_linux_extra_distro_candidates_with(&linux_prof, &var_cache);
    assert_eq!(distro_cands.len(), 5);

    // MacPorts
    let mp_dir = tmp.path().join("macports");
    fs::create_dir_all(mp_dir.join("distfiles")).unwrap();
    fs::create_dir_all(mp_dir.join("logs")).unwrap();
    let mp_cands = collect_macports_candidates_in(&mac_prof, &mp_dir);
    assert_eq!(mp_cands.len(), 2);

    // Scoop old versions + $PatchCache$
    let scoop_app = tmp.path().join("scoop/apps/git");
    fs::create_dir_all(scoop_app.join("2.44.0")).unwrap();
    fs::create_dir_all(scoop_app.join("2.45.0")).unwrap();
    set_mtime_days_ago(&scoop_app.join("2.44.0"), 30);
    #[cfg(unix)]
    std::os::unix::fs::symlink("2.45.0", scoop_app.join("current")).unwrap();
    let scoop_cands = collect_scoop_old_version_candidates(&paths);
    assert_eq!(scoop_cands.len(), 1);
    assert_eq!(scoop_cands[0].path, scoop_app.join("2.44.0"));

    let win_dir = tmp.path().join("Windows");
    fs::create_dir_all(win_dir.join("Installer/$PatchCache$")).unwrap();
    let patch_cand = collect_windows_patchcache_candidate(&win_prof, &win_dir).unwrap();
    assert_eq!(patch_cand.risk, RiskLevel::Caution);
    assert!(!patch_cand.selected_by_default);

    // CoreSimulator unavailable runtime JSON parser + builder
    let simctl_json = r#"{
      "11111111-1111-1111-1111-111111111111": {
        "identifier": "11111111-1111-1111-1111-111111111111",
        "build": "21A328",
        "platformIdentifier": "com.apple.platform.iphonesimulator",
        "version": "17.0",
        "state": "Unusable",
        "deletable": true,
        "sizeBytes": 4294967296,
        "isAvailable": false
      },
      "22222222-2222-2222-2222-222222222222": {
        "identifier": "22222222-2222-2222-2222-222222222222",
        "build": "22A335",
        "version": "18.0",
        "state": "Ready",
        "deletable": true,
        "sizeBytes": 5000000000,
        "isAvailable": true
      }
    }"#;
    let parsed_rts = parse_simctl_runtime_list_json(simctl_json);
    assert_eq!(parsed_rts.len(), 1);
    let rt_items = build_coresimulator_unavailable_runtime_items(&parsed_rts, tmp.path(), &[]);
    assert_eq!(rt_items.len(), 1);
    assert_eq!(
        rt_items[0].method,
        CleanMethod::CliCommand {
            program: "xcrun".to_string(),
            args: vec![
                "simctl".to_string(),
                "runtime".to_string(),
                "delete".to_string(),
                "11111111-1111-1111-1111-111111111111".to_string(),
            ],
        }
    );

    // K8s & Homelab parsers + pruners
    let crictl = parse_crictl_images_json(
        r#"{"images":[{"id":"sha256:abc","repoTags":["<none>:<none>"],"size":"1048576"}]}"#,
    );
    assert_eq!(crictl.len(), 1);
    assert!(crictl[0].dangling);

    let incus = parse_incus_images_json(
        r#"[{"fingerprint":"deadbeef","cached":true,"auto_update":true,"size":2048,"aliases":[{"name":"ubuntu/24.04"}]}]"#,
    );
    assert_eq!(incus.len(), 1);
    assert!(incus[0].cached);

    // minikube, kind, colima, plex, jellyfin, immich
    for rel in [
        ".minikube/cache",
        ".cache/kind",
        ".cache/colima",
        ".cache/plexmediaserver",
        ".cache/jellyfin/transcodes",
        ".cache/immich",
    ] {
        let d = tmp.path().join(rel);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("blob.dat"), vec![9u8; 512]).unwrap();
    }

    // Home Assistant recorder DB
    let ha_dir = tmp.path().join(".homeassistant");
    fs::create_dir_all(&ha_dir).unwrap();
    let ha_db = ha_dir.join("home-assistant_v2.db");
    let conn = rusqlite::Connection::open(&ha_db).unwrap();
    conn.execute_batch(
        "CREATE TABLE events (id INTEGER PRIMARY KEY); INSERT INTO events VALUES (1);",
    )
    .unwrap();
    drop(conn);
    let ha_items = scan_home_assistant_recorder_dbs(&paths, &[], &cancel).unwrap();
    assert_eq!(ha_items.len(), 1);
    assert_eq!(ha_items[0].method, CleanMethod::SqliteVacuum);

    // *arr logs & backups (5 backups -> keep newest 3, clean oldest 2)
    let sonarr_logs = tmp.path().join(".config/Sonarr/logs");
    let sonarr_bk = tmp.path().join(".config/Sonarr/Backups/scheduled");
    fs::create_dir_all(&sonarr_logs).unwrap();
    fs::create_dir_all(&sonarr_bk).unwrap();
    fs::write(sonarr_logs.join("sonarr.txt"), b"log").unwrap();
    for days in 1..=5u64 {
        let f = sonarr_bk.join(format!("sonarr_backup_{days}.zip"));
        fs::write(&f, vec![1u8; 256]).unwrap();
        set_mtime_days_ago(&f, days);
    }
    let arr_items = scan_arr_logs_and_backups(&paths, &[], &cancel).unwrap();
    assert!(arr_items.iter().any(|i| i.path == sonarr_logs));
    let bk_clean: Vec<_> = arr_items
        .iter()
        .filter(|i| i.label.contains("Scheduled Backup"))
        .collect();
    assert_eq!(bk_clean.len(), 2);

    // nginx / caddy / traefik rotated logs ONLY (never active .log)
    let nginx_dir = tmp.path().join("var/log/nginx");
    fs::create_dir_all(&nginx_dir).unwrap();
    fs::write(nginx_dir.join("access.log"), b"active-log").unwrap();
    fs::write(nginx_dir.join("access.log.1"), b"rotated-1").unwrap();
    fs::write(nginx_dir.join("access.log.2.gz"), b"rotated-gz").unwrap();
    assert!(!is_rotated_log_filename("access.log"));
    assert!(is_rotated_log_filename("access.log.1"));
    assert!(is_rotated_log_filename("access.log.2.gz"));
    let proxy_items =
        scan_rotated_proxy_logs_in(&linux_prof, &[("nginx", nginx_dir.clone())], &cancel).unwrap();
    assert_eq!(proxy_items.len(), 2);
    assert!(!proxy_items.iter().any(|i| i.path.ends_with("access.log")));

    // K8sHomelabCleaner module end-to-end
    let kh_items = K8sHomelabCleaner.scan(&ctx_lin, &cancel).await.unwrap();
    assert!(kh_items.iter().any(|i| i.label.contains("minikube")));
    assert!(kh_items.iter().any(|i| i.label.contains("Home Assistant")));
    assert!(kh_items.iter().any(|i| i.label.contains("Sonarr")));

    // Registry + TOML rules check (Flatpak/Snap matrices + modern_desktop)
    let rules = load_rules(&paths).unwrap();
    assert!(rules.iter().any(|r| r.id == "app.modern_desktop"));
    let chrome = rules.iter().find(|r| r.id == "browser.chrome").unwrap();
    assert!(
        chrome.targets[0]
            .paths
            .iter()
            .any(|p| p.contains(".var/app/com.google.Chrome"))
    );

    let registry = CleanerRegistry::with_builtins(&paths).unwrap();
    let ids: Vec<String> = registry.modules().iter().map(|m| m.meta().id).collect();
    assert!(ids.contains(&"system.gaming_sandboxes".to_string()));
    assert!(ids.contains(&"system.creative_studio".to_string()));
    assert!(ids.contains(&"system.k8s_homelab".to_string()));
    assert!(ids.contains(&"app.modern_desktop".to_string()));
    // Sanity check category count
    assert!(
        registry
            .modules()
            .iter()
            .any(|m| m.meta().category == CleanerCategory::App)
    );
}
