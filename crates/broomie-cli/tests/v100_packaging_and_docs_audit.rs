#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crates/broomie-cli sits two levels below workspace root")
        .to_path_buf()
}

fn read_non_empty(root: &Path, rel: &str) -> String {
    let path = root.join(rel);
    assert!(path.is_file(), "missing expected file: {}", path.display());
    let content = fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
    assert!(
        !content.trim().is_empty(),
        "expected non-empty file: {}",
        path.display()
    );
    content
}

#[test]
fn v100_manpage_file_matches_cli_stdout_byte_for_byte() {
    let root = repo_root();
    let committed_path = root.join("packaging/man/broomie.1");
    assert!(
        committed_path.is_file(),
        "missing packaging/man/broomie.1 at {}",
        committed_path.display()
    );
    let committed_bytes = fs::read(&committed_path).expect("read packaging/man/broomie.1 bytes");
    assert!(
        !committed_bytes.is_empty(),
        "packaging/man/broomie.1 must not be empty"
    );

    let tmp = tempfile::tempdir().expect("create isolated tempdir");
    let home = tmp.path().join("home");
    let out = Command::new(env!("CARGO_BIN_EXE_broomie"))
        .arg("manpage")
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", tmp.path().join("xdg-cfg"))
        .env("XDG_DATA_HOME", tmp.path().join("xdg-data"))
        .env("XDG_CACHE_HOME", tmp.path().join("xdg-cache"))
        .env("XDG_STATE_HOME", tmp.path().join("xdg-state"))
        .output()
        .expect("execute broomie manpage");

    assert!(
        out.status.success(),
        "broomie manpage exited with {:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "broomie manpage must emit nothing to stderr, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.stdout, committed_bytes,
        "packaging/man/broomie.1 drifted from `broomie manpage` stdout"
    );

    let expected_ver = env!("CARGO_PKG_VERSION");
    let expected_th = format!(r#".TH BROOMIE 1 "" "broomie {expected_ver}""#);
    let roff = String::from_utf8(committed_bytes).expect("manpage must be UTF-8");
    assert!(
        roff.contains(&expected_th),
        "manpage missing {expected_ver} .TH header"
    );
    assert!(
        roff.contains("GPL\\-3.0\\-only"),
        "manpage missing GPL-3.0-only license"
    );
}

#[test]
fn v100_packaging_manifests_exist_parse_and_match_metadata() {
    let root = repo_root();
    let expected_ver = env!("CARGO_PKG_VERSION");
    let expected_tag = format!("v{expected_ver}");

    // Verify desktop ID source of truth in assets/linux/broomie.desktop
    let desktop = read_non_empty(&root, "assets/linux/broomie.desktop");
    assert!(
        desktop.contains("StartupWMClass=dev.broomie.app"),
        "assets/linux/broomie.desktop must declare StartupWMClass=dev.broomie.app"
    );
    assert!(
        desktop.contains("Exec=broomie-gui"),
        "assets/linux/broomie.desktop must declare Exec=broomie-gui"
    );

    // 1. Linux packaging
    let metainfo = read_non_empty(&root, "packaging/linux/dev.broomie.app.metainfo.xml");
    assert!(metainfo.contains("<?xml"));
    assert!(metainfo.contains("<component"));
    assert!(metainfo.contains("</component>"));
    assert!(metainfo.contains("<id>dev.broomie.app</id>"));
    assert!(metainfo.contains("<project_license>GPL-3.0-only</project_license>"));
    assert!(
        metainfo.contains("<launchable type=\"desktop-id\">dev.broomie.app.desktop</launchable>")
    );
    assert!(metainfo.contains(&format!("<release version=\"{expected_ver}\"")));

    let service = read_non_empty(&root, "packaging/linux/broomie.service");
    assert!(service.contains("broomie daemon run --no-idle-exit"));
    assert!(service.contains("NoNewPrivileges=yes"));
    assert!(service.contains(&format!("(v{expected_ver})")));

    let pkgbuild = read_non_empty(&root, "packaging/linux/aur/PKGBUILD");
    assert!(pkgbuild.contains("pkgname=('broomie' 'broomie-gui')"));
    assert!(pkgbuild.contains(&format!("pkgver={expected_ver}")));
    assert!(pkgbuild.contains("GPL-3.0-only"));
    assert!(pkgbuild.contains("broomie.1"));
    assert!(pkgbuild.contains("broomie.desktop"));
    assert!(pkgbuild.contains("dev.broomie.app.metainfo.xml"));
    assert!(pkgbuild.contains("completions"));

    let srcinfo = read_non_empty(&root, "packaging/linux/aur/.SRCINFO");
    assert!(srcinfo.contains(&format!("pkgver = {expected_ver}")));
    assert!(srcinfo.contains("license = GPL-3.0-only"));
    assert!(srcinfo.contains("pkgname = broomie"));
    assert!(srcinfo.contains("pkgname = broomie-gui"));

    let flatpak = read_non_empty(&root, "packaging/linux/flatpak/dev.broomie.app.yml");
    assert!(flatpak.contains("id: dev.broomie.app"));
    assert!(flatpak.contains(&format!("tags/{expected_tag}.tar.gz")));
    assert!(flatpak.contains(&format!("broomie-{expected_tag}-vendor.tar.xz")));
    assert!(flatpak.contains("GPL-3.0-only"));
    assert!(flatpak.contains("command: broomie-gui"));

    let deb_control = read_non_empty(&root, "packaging/linux/deb/control");
    assert!(
        !deb_control.contains("\nVersion:") && !deb_control.contains("\nLicense:"),
        "debian/control must not declare Version or License fields"
    );
    assert!(deb_control.contains("Package: broomie"));
    assert!(deb_control.contains("Package: broomie-gui"));
    let deb_changelog = read_non_empty(&root, "packaging/linux/deb/changelog");
    assert!(deb_changelog.contains(&format!("broomie ({expected_ver}-1)")));
    let deb_copyright = read_non_empty(&root, "packaging/linux/deb/copyright");
    assert!(deb_copyright.contains("GPL-3.0-only"));

    let rpm_spec = read_non_empty(&root, "packaging/linux/rpm/broomie.spec");
    assert!(rpm_spec.contains(&format!("Version:        {expected_ver}")));
    assert!(rpm_spec.contains("License:        GPL-3.0-only"));
    assert!(rpm_spec.contains("dev.broomie.app.metainfo.xml"));

    // 2. macOS packaging
    let formula = read_non_empty(&root, "packaging/macos/Formula/broomie.rb");
    assert!(formula.contains(&format!("version \"{expected_ver}\"")));
    assert!(formula.contains("GPL-3.0-only"));
    assert!(formula.contains("broomie.1"));
    assert!(formula.contains("completions"));

    let cask = read_non_empty(&root, "packaging/macos/Casks/broomie.rb");
    assert!(cask.contains(&format!("version \"{expected_ver}\"")));
    assert!(cask.contains("GPL-3.0-only"));
    assert!(cask.contains("Broomie.app"));

    let helper_plist = read_non_empty(&root, "packaging/macos/dev.broomie.helper.plist");
    assert!(helper_plist.contains("<?xml"));
    assert!(helper_plist.contains("<plist"));
    assert!(helper_plist.contains("</plist>"));
    assert!(helper_plist.contains("<string>dev.broomie.helper</string>"));
    assert!(helper_plist.contains("<key>AssociatedBundleIdentifiers</key>"));
    assert!(helper_plist.contains("<string>dev.broomie.app</string>"));
    assert!(helper_plist.contains(&format!("v{expected_ver}")));
    assert!(helper_plist.contains("GPL-3.0-only"));

    let macos_dmg_script = read_non_empty(&root, "scripts/release/package-macos-dmg.sh");
    assert!(
        !macos_dmg_script.contains("codesign --force --deep"),
        "package-macos-dmg.sh must use inside-out signing without deprecated --deep on codesign --sign"
    );
    assert!(
        macos_dmg_script.contains("codesign -d -r-"),
        "package-macos-dmg.sh must verify the embedded Designated Requirement via codesign -d -r-"
    );
    assert!(
        macos_dmg_script.contains("codesign --verify --deep --strict"),
        "package-macos-dmg.sh must verify bundle structure strictly"
    );
    assert!(
        macos_dmg_script.contains("hdiutil create") && macos_dmg_script.contains("-size "),
        "package-macos-dmg.sh must pass explicit -size headroom to hdiutil create"
    );
    let macos_standalone_script = read_non_empty(&root, "scripts/release/sign-macos-standalone.sh");
    assert!(
        macos_standalone_script.contains("codesign -d -r-"),
        "sign-macos-standalone.sh must verify Designated Requirement"
    );

    // Cross-check MACOS_HELPER_LABEL in crates/broomie-helper
    let helper_templates = read_non_empty(&root, "crates/broomie-helper/src/templates.rs");
    assert!(
        helper_templates.contains("pub const MACOS_HELPER_LABEL: &str = \"dev.broomie.helper\";"),
        "plist label must stay aligned with MACOS_HELPER_LABEL"
    );

    // 3. Windows packaging
    let winget_ver = read_non_empty(&root, "packaging/windows/winget/EraOss.Broomie.yaml");
    assert!(winget_ver.contains("PackageIdentifier: EraOss.Broomie"));
    assert!(winget_ver.contains(&format!("PackageVersion: {expected_ver}")));

    let winget_inst = read_non_empty(
        &root,
        "packaging/windows/winget/EraOss.Broomie.installer.yaml",
    );
    assert!(winget_inst.contains("PackageIdentifier: EraOss.Broomie"));
    assert!(winget_inst.contains(&format!("PackageVersion: {expected_ver}")));
    assert!(winget_inst.contains("broomie-gui-x86_64-pc-windows-msvc.msi"));

    let winget_locale = read_non_empty(
        &root,
        "packaging/windows/winget/EraOss.Broomie.locale.en-US.yaml",
    );
    assert!(winget_locale.contains("PackageIdentifier: EraOss.Broomie"));
    assert!(winget_locale.contains(&format!("PackageVersion: {expected_ver}")));
    assert!(winget_locale.contains("License: GPL-3.0-only"));

    let scoop_raw = read_non_empty(&root, "packaging/windows/scoop/broomie.json");
    let scoop: serde_json::Value =
        serde_json::from_str(&scoop_raw).expect("scoop/broomie.json must be valid JSON");
    assert_eq!(scoop["version"].as_str(), Some(expected_ver));
    assert_eq!(scoop["license"].as_str(), Some("GPL-3.0-only"));
    assert!(
        scoop["bin"]
            .as_array()
            .is_some_and(|bins| bins.iter().any(|b| b.as_str() == Some("broomie.exe"))),
        "scoop/broomie.json must expose broomie.exe"
    );

    // 4. CI workflow check
    let ci_yml = read_non_empty(&root, ".github/workflows/ci.yml");
    assert!(ci_yml.contains("typos-cli"));
    assert!(ci_yml.contains("typos"));
    assert!(ci_yml.contains("v100_"));
}

#[test]
fn v100_release_signing_and_minisig_audit() {
    let root = repo_root();

    let release_yml = read_non_empty(&root, ".github/workflows/release.yml");
    assert!(
        release_yml.contains("sha256.sum.minisig"),
        "release.yml must sign consolidated sha256.sum into sha256.sum.minisig"
    );
    assert!(
        release_yml.contains("MINISIGN_SECRET_KEY"),
        "release.yml must wire MINISIGN_SECRET_KEY for release signing"
    );
    assert!(
        release_yml.contains("BROOMIE_RELEASE_MINISIGN_PUBKEY"),
        "release.yml must forward BROOMIE_RELEASE_MINISIGN_PUBKEY to release builds and verification"
    );
    assert!(
        release_yml.contains("minisign -V"),
        "release.yml must verify sha256.sum.minisig fail-closed before publishing"
    );
    assert!(
        release_yml.contains(r#"install -m 600 /dev/null "$KEY_FILE""#)
            && release_yml.contains(r#"install -m 600 /dev/null "$PASS_FILE""#),
        "release.yml must pre-create $KEY_FILE and $PASS_FILE with mode 600 before writing"
    );
    for required_art in [
        "aarch64-apple-darwin.dmg",
        "x86_64-apple-darwin.dmg",
        "aarch64-unknown-linux-gnu.AppImage",
        "x86_64-unknown-linux-gnu.AppImage",
        "aarch64-pc-windows-msvc.msi",
        "x86_64-pc-windows-msvc.msi",
    ] {
        assert!(
            release_yml.contains(required_art),
            "release.yml must verify {required_art} is present in consolidated sha256.sum"
        );
    }

    let auto_release_yml = read_non_empty(&root, ".github/workflows/auto-release.yml");
    assert!(
        auto_release_yml.contains("MINISIGN_SECRET_KEY"),
        "auto-release.yml preflight must pass MINISIGN_SECRET_KEY to check_signing_credentials.sh"
    );
    assert!(
        auto_release_yml.contains("BROOMIE_RELEASE_MINISIGN_PUBKEY"),
        "auto-release.yml preflight must pass BROOMIE_RELEASE_MINISIGN_PUBKEY to check_signing_credentials.sh"
    );

    let check_creds = read_non_empty(&root, "scripts/release/check_signing_credentials.sh");
    assert!(
        check_creds.contains("MINISIGN_SECRET_KEY"),
        "check_signing_credentials.sh must enforce MINISIGN_SECRET_KEY when BROOMIE_SIGNING_POLICY=required"
    );
}

#[test]
fn v100_en_and_vi_documentation_completeness_and_accuracy() {
    let root = repo_root();

    let en_docs = [
        "README.md",
        "CHANGELOG.md",
        "docs/architecture.md",
        "docs/safety-model.md",
        "docs/writing-a-cleaner.md",
        "docs/cli-reference.md",
        "docs/mcp-and-helper-guide.md",
        "docs/recovery-and-homelab-guide.md",
        "docs/benchmarks.md",
    ];
    for rel in en_docs {
        let _ = read_non_empty(&root, rel);
    }

    let vi_docs = [
        "docs/vi/README.md",
        "docs/vi/architecture.md",
        "docs/vi/safety-model.md",
        "docs/vi/cli-reference.md",
        "docs/vi/mcp-and-helper-guide.md",
        "docs/vi/recovery-and-homelab-guide.md",
    ];
    for rel in vi_docs {
        let _ = read_non_empty(&root, rel);
    }

    let tools = broomie_mcp::list_tools();
    let total = tools.len();
    let tool_names: BTreeSet<&str> = tools.iter().map(|tool| tool.name.as_str()).collect();

    let readme = read_non_empty(&root, "README.md");
    assert!(
        readme.contains(&format!("({total} Total)")),
        "README.md MCP table header must state the real tool count ({total})"
    );
    assert!(
        readme.contains(&format!("across all **{total} tools**")),
        "README.md MCP prose must state the real tool count ({total})"
    );

    let table_start = readme
        .find("| Category | Read-Only Tools")
        .expect("README.md must document the MCP tool categories in a table");
    let table_end = readme[table_start..]
        .find("See [MCP & Helper Guide]")
        .map(|offset| table_start + offset)
        .expect("README.md MCP tool table must be followed by the guide link");
    let mcp_section = &readme[table_start..table_end];

    let mut documented = BTreeSet::new();
    let mut category_total = 0usize;
    for line in mcp_section.lines() {
        if !line.starts_with("| **") {
            continue;
        }
        let label = line.split('|').nth(1).unwrap_or_default();
        let open = label
            .find('(')
            .unwrap_or_else(|| panic!("MCP category row lacks a count: {line}"));
        let close = label[open..]
            .find(')')
            .map(|offset| open + offset)
            .unwrap_or_else(|| panic!("MCP category row lacks a closing paren: {line}"));
        category_total += label[open + 1..close]
            .trim()
            .parse::<usize>()
            .unwrap_or_else(|_| panic!("MCP category row has a non-numeric count: {line}"));
    }
    assert_eq!(
        category_total, total,
        "README.md MCP per-category counts must sum to the real tool count ({total})"
    );

    let mut rest = mcp_section;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else { break };
        let token = &after[..end];
        let is_legacy_name = [
            "find_large_files",
            "scan_optimizations",
            "scan_media_duplicates",
            "scan_broken_files",
        ]
        .contains(&token);
        if token.starts_with("broomie_") || is_legacy_name {
            documented.insert(token.to_string());
        }
        rest = &after[end + 1..];
    }
    assert_eq!(
        documented.len(),
        total,
        "README.md MCP table must list exactly the {total} tools from broomie_mcp::list_tools()"
    );
    for tool in &tools {
        assert!(
            documented.contains(tool.name.as_str()),
            "README.md MCP table is missing tool `{}`",
            tool.name
        );
    }
    for name in &documented {
        assert!(
            tool_names.contains(name.as_str()),
            "README.md MCP table documents `{name}`, which broomie_mcp::list_tools() does not expose"
        );
    }

    assert!(
        readme.contains("13"),
        "README.md must accurately document the 13-crate workspace"
    );
    assert!(
        !readme.contains("35 MCP") && !readme.contains("35 read-only"),
        "README.md must not contain stale 35-tool MCP counts"
    );
    assert!(
        !readme.contains("12-crate") && !readme.contains("12 crate"),
        "README.md must not contain stale 12-crate workspace counts"
    );

    let changelog = read_non_empty(&root, "CHANGELOG.md");
    assert!(
        changelog.contains("1.0.0"),
        "CHANGELOG.md must include the 1.0.0 release entry"
    );
    let expected_ver = env!("CARGO_PKG_VERSION");
    assert!(
        changelog.contains(expected_ver),
        "CHANGELOG.md must include the {expected_ver} release entry"
    );
}
