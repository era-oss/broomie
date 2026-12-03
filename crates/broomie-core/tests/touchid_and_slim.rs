use std::path::{Path, PathBuf};

use broomie_core::platform::{ElevationTool, LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel};
use broomie_core::{
    CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_MAGIC, FAT_MAGIC_64, build_touchid_elevation_plan,
    inspect_touchid_status_at, parse_macho_fat_slices, parse_macho_fat_slices_with_file_len,
    parse_pam_tid_enabled, reclaimable_x86_64_bytes, render_sudo_local_with_tid,
    scan_universal_apps, slim_binary_command_plan, slim_verification_description,
    slim_verify_codesign_command,
};
use tempfile::TempDir;

fn macos_arm64_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::MacOs {
            version: "15.2".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Aqua".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Osascript, ElevationTool::Sudo],
    }
}

fn linux_x86_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "linux-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    }
}

fn build_fat32_header(slices: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + slices.len() * 20);
    out.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    for &(cputype, offset, size) in slices {
        out.extend_from_slice(&cputype.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
        out.extend_from_slice(&offset.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&14u32.to_be_bytes()); // align
    }
    out
}

fn build_fat64_header(slices: &[(u32, u64, u64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + slices.len() * 32);
    out.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    for &(cputype, offset, size) in slices {
        out.extend_from_slice(&cputype.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
        out.extend_from_slice(&offset.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&14u32.to_be_bytes()); // align
        out.extend_from_slice(&0u32.to_be_bytes()); // reserved
    }
    out
}

#[test]
fn touchid_pam_parsing_and_idempotent_rendering() {
    assert!(!parse_pam_tid_enabled(""));
    assert!(!parse_pam_tid_enabled("# auth sufficient pam_tid.so\n"));
    assert!(!parse_pam_tid_enabled("auth optional pam_tid.so\n"));
    assert!(parse_pam_tid_enabled(
        "auth       sufficient     pam_tid.so\n"
    ));
    assert!(parse_pam_tid_enabled(
        "auth required /usr/lib/pam/pam_tid.so # comment\n"
    ));

    // Enable from None
    let enabled_fresh = render_sudo_local_with_tid(None, true);
    assert!(parse_pam_tid_enabled(&enabled_fresh));
    assert_eq!(
        render_sudo_local_with_tid(Some(&enabled_fresh), true),
        enabled_fresh,
        "enabling twice must be idempotent"
    );

    // Enable while preserving existing template comments & pam_reattach
    let existing =
        "# sudo_local: local auth\n#auth sufficient pam_tid.so\nauth optional pam_reattach.so\n";
    let enabled_existing = render_sudo_local_with_tid(Some(existing), true);
    assert!(parse_pam_tid_enabled(&enabled_existing));
    assert!(enabled_existing.contains("# sudo_local: local auth"));
    assert!(enabled_existing.contains("auth optional pam_reattach.so"));

    // Disable removes active rule while keeping user lines intact
    let disabled = render_sudo_local_with_tid(Some(&enabled_existing), false);
    assert!(!parse_pam_tid_enabled(&disabled));
    assert!(disabled.contains("# sudo_local: local auth"));
    assert!(disabled.contains("auth optional pam_reattach.so"));
    assert_eq!(
        render_sudo_local_with_tid(Some(&disabled), false),
        disabled,
        "disabling twice must be idempotent"
    );
}

#[test]
fn touchid_status_inspection_and_elevation_plan() {
    let tmp = TempDir::new().expect("tempdir");
    let sudo_local = tmp.path().join("sudo_local");
    let legacy_sudo = tmp.path().join("sudo");
    std::fs::write(&legacy_sudo, "auth sufficient pam_tid.so\n").expect("write legacy");

    let linux = linux_x86_profile();
    let linux_status = inspect_touchid_status_at(&linux, &sudo_local, &legacy_sudo);
    assert!(!linux_status.supported_os);
    assert!(!linux_status.enabled);
    assert!(build_touchid_elevation_plan(&linux, true, "auth sufficient pam_tid.so\n").is_none());

    let mac = macos_arm64_profile();
    let mac_legacy = inspect_touchid_status_at(&mac, &sudo_local, &legacy_sudo);
    assert!(mac_legacy.supported_os);
    assert!(mac_legacy.enabled);
    assert!(mac_legacy.legacy_sudo_has_tid);

    std::fs::write(&sudo_local, "auth sufficient pam_tid.so\n").expect("write sudo_local");
    std::fs::write(&legacy_sudo, "auth required pam_opendirectory.so\n").expect("write clean sudo");
    let mac_local = inspect_touchid_status_at(&mac, &sudo_local, &legacy_sudo);
    assert!(mac_local.supported_os);
    assert!(mac_local.enabled);
    assert!(!mac_local.legacy_sudo_has_tid);

    let plan = build_touchid_elevation_plan(&mac, true, "auth sufficient pam_tid.so\n")
        .expect("macOS elevation plan");
    let display = plan.display_target_command();
    assert!(display.contains("0444"));
    assert!(display.contains("/etc/pam.d/sudo_local"));
    assert!(build_touchid_elevation_plan(&mac, true, "bad\0content").is_none());
}

#[test]
fn slim_parses_fat32_and_fat64_macho_headers_safely() {
    let fat32 = build_fat32_header(&[
        (CPU_TYPE_X86_64, 16_384, 2_500_000),
        (CPU_TYPE_ARM64, 2_523_136, 2_100_000),
    ]);
    let slices32 = parse_macho_fat_slices(&fat32).expect("parse fat32");
    assert_eq!(slices32.len(), 2);
    assert_eq!(slices32[0].cputype, CPU_TYPE_X86_64);
    assert_eq!(slices32[0].size, 2_500_000);
    assert_eq!(slices32[1].cputype, CPU_TYPE_ARM64);
    assert_eq!(reclaimable_x86_64_bytes(&slices32), 2_500_000);

    let fat64 = build_fat64_header(&[
        (CPU_TYPE_X86_64, 16_384, 4_294_967_300),
        (CPU_TYPE_ARM64, 4_295_000_000, 3_000_000_000),
    ]);
    let slices64 = parse_macho_fat_slices(&fat64).expect("parse fat64");
    assert_eq!(slices64.len(), 2);
    assert_eq!(reclaimable_x86_64_bytes(&slices64), 4_294_967_300);

    // x86_64-only fat header has 0 reclaimable bytes (never slimmed).
    let x86_only = build_fat32_header(&[(CPU_TYPE_X86_64, 16_384, 1_000_000)]);
    let slices_x86 = parse_macho_fat_slices(&x86_only).expect("parse x86 only");
    assert_eq!(reclaimable_x86_64_bytes(&slices_x86), 0);

    // Truncated / malformed / Java .class headers return None cleanly without panicking.
    assert!(parse_macho_fat_slices(&[]).is_none());
    assert!(parse_macho_fat_slices(&fat32[..12]).is_none());
    let java_class = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0x00, 0x10];
    assert!(parse_macho_fat_slices(&java_class).is_none());
    assert!(parse_macho_fat_slices_with_file_len(&fat32, 100).is_none());
    assert!(parse_macho_fat_slices_with_file_len(&fat32, 2_523_136 + 2_100_000).is_some());
}

#[test]
fn slim_scans_synthetic_universal_apps_and_enforces_skip_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let apps_root = tmp.path().join("Applications");
    std::fs::create_dir_all(&apps_root).expect("mkdir apps");

    let fat_bytes = build_fat32_header(&[
        (CPU_TYPE_X86_64, 16_384, 5_000_000),
        (CPU_TYPE_ARM64, 5_016_384, 4_000_000),
    ]);

    // 1. Normal universal app -> actionable candidate
    let good_app = apps_root.join("FastTool.app");
    std::fs::create_dir_all(good_app.join("Contents/MacOS")).expect("mkdir macos");
    std::fs::write(
        good_app.join("Contents/Info.plist"),
        "<dict><key>CFBundleDisplayName</key><string>FastTool</string></dict>",
    )
    .expect("write plist");
    std::fs::write(good_app.join("Contents/MacOS/FastTool"), &fat_bytes).expect("write fat bin");

    // 2. App Store app (_MASReceipt) -> skipped with reason
    let mas_app = apps_root.join("StoreApp.app");
    std::fs::create_dir_all(mas_app.join("Contents/MacOS")).expect("mkdir macos");
    std::fs::create_dir_all(mas_app.join("Contents/_MASReceipt")).expect("mkdir receipt");
    std::fs::write(mas_app.join("Contents/MacOS/StoreApp"), &fat_bytes).expect("write fat bin");

    // 3. Rosetta-forced app (LSArchitecturesForX86_64) -> skipped with reason
    let rosetta_app = apps_root.join("LegacyPluginHost.app");
    std::fs::create_dir_all(rosetta_app.join("Contents/MacOS")).expect("mkdir macos");
    std::fs::write(
        rosetta_app.join("Contents/Info.plist"),
        "<dict><key>CFBundleName</key><string>LegacyHost</string><key>LSArchitecturesForX86_64</key><array><string>x86_64</string></array></dict>",
    )
    .expect("write plist");
    std::fs::write(rosetta_app.join("Contents/MacOS/LegacyHost"), &fat_bytes)
        .expect("write fat bin");

    // Non-macOS profile returns empty.
    assert!(scan_universal_apps(std::slice::from_ref(&apps_root), &linux_x86_profile()).is_empty());

    let candidates = scan_universal_apps(&[apps_root], &macos_arm64_profile());
    assert_eq!(candidates.len(), 3);

    let fast = candidates
        .iter()
        .find(|c| c.app_name == "FastTool")
        .expect("FastTool candidate");
    assert_eq!(fast.reclaimable_bytes, 5_000_000);
    assert!(fast.skipped_reason.is_none());
    assert_eq!(fast.binary_paths.len(), 1);

    let store = candidates
        .iter()
        .find(|c| c.app_name == "StoreApp")
        .expect("StoreApp candidate");
    assert!(
        store
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.contains("_MASReceipt"))
    );

    let rosetta = candidates
        .iter()
        .find(|c| c.app_name == "LegacyHost")
        .expect("LegacyHost candidate");
    assert!(
        rosetta
            .skipped_reason
            .as_deref()
            .is_some_and(|r| r.contains("LSArchitecturesForX86_64"))
    );

    let (prog, args) = slim_binary_command_plan(
        Path::new("/Applications/FastTool.app/Contents/MacOS/FastTool"),
        Path::new("/tmp/FastTool.arm64"),
    );
    assert_eq!(prog, "lipo");
    assert_eq!(
        args,
        vec![
            "-thin",
            "arm64",
            "/Applications/FastTool.app/Contents/MacOS/FastTool",
            "-output",
            "/tmp/FastTool.arm64"
        ]
    );

    let (cs_prog, cs_args) =
        slim_verify_codesign_command(&PathBuf::from("/Applications/FastTool.app"));
    assert_eq!(cs_prog, "codesign");
    assert_eq!(
        cs_args,
        vec![
            "--verify",
            "--deep",
            "--strict",
            "/Applications/FastTool.app"
        ]
    );
    assert!(
        slim_verification_description(Path::new("/Applications/FastTool.app"))
            .contains("codesign --verify --deep --strict")
    );
}
