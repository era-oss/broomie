use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use broomie_core::Language;
use broomie_gui::state::{
    AgentsSubView, AutomationSubTab, DevCachesSubView, GuiSection, GuiSidebarGroup, GuiUiMode,
    MonitorSubView, RecoverySubTab, SettingsTab,
};
use broomie_i18n::tr;

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| panic!("expected crate under <workspace>/crates/broomie-gui"))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) => panic!("failed to read {}: {err}", dir.display()),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => panic!("failed to read dir entry under {}: {err}", dir.display()),
        };
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Returns only production lines from a Rust source file (excluding `tests.rs` and trailing
/// `#[cfg(test)]` modules so unit-test fixtures never trigger production source assertions).
fn production_source_lines(path: &Path) -> Vec<(usize, String)> {
    if path.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
        return Vec::new();
    }
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) => panic!("failed to read {}: {err}", path.display()),
    };
    let mut lines = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        lines.push((idx + 1, line.to_string()));
    }
    lines
}

/// Strips `//` line comments and doc comments so descriptive comments do not false-positive.
fn code_without_line_comment(line: &str) -> &str {
    match line.find("//") {
        Some(idx) => &line[..idx],
        None => line,
    }
}

#[test]
fn v100_five_group_sidebar_ia_invariants_and_clean_recovery_separation() {
    assert_eq!(
        GuiSidebarGroup::ALL.len(),
        5,
        "GUI must preserve the 5-group Sidebar IA"
    );
    assert_eq!(
        GuiSection::ALL.len(),
        15,
        "GUI must preserve the 15 sections (Overview + 13 across 5 groups + Logs)"
    );
    assert_eq!(
        RecoverySubTab::ALL.len(),
        6,
        "Recovery must preserve 6 sub-tabs"
    );
    assert_eq!(
        SettingsTab::ALL.len(),
        7,
        "Settings must preserve 7 sub-tabs (Update & About live in dedicated sections)"
    );
    assert_eq!(
        MonitorSubView::ALL.len(),
        5,
        "Monitor must use the unified 5 sub-views (Overview, Processes, Hardware, Network, Automation)"
    );

    // CleanStorage and SafetyRecovery must remain strictly separate sidebar groups.
    assert_ne!(
        GuiSidebarGroup::CleanStorage,
        GuiSidebarGroup::SafetyRecovery
    );
    assert_ne!(
        GuiSidebarGroup::CleanStorage.default_section(),
        GuiSidebarGroup::SafetyRecovery.default_section()
    );
    assert_eq!(
        GuiSidebarGroup::CleanStorage.default_section(),
        GuiSection::Cleaner
    );
    assert_eq!(
        GuiSidebarGroup::SafetyRecovery.default_section(),
        GuiSection::Recovery
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Cleaner),
        Some(GuiSidebarGroup::CleanStorage)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::DevCaches),
        Some(GuiSidebarGroup::CleanStorage)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Disk),
        Some(GuiSidebarGroup::CleanStorage)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Recovery),
        Some(GuiSidebarGroup::SafetyRecovery)
    );

    let expected_groups = [
        GuiSidebarGroup::CleanStorage,
        GuiSidebarGroup::AppsTune,
        GuiSidebarGroup::SafetyRecovery,
        GuiSidebarGroup::MonitorAi,
        GuiSidebarGroup::AppSystem,
    ];
    assert_eq!(GuiSidebarGroup::ALL, expected_groups);

    let mut group_keys = BTreeSet::new();
    let mut group_i18n = BTreeSet::new();
    for group in GuiSidebarGroup::ALL {
        assert!(
            group_keys.insert(group.group_key()),
            "duplicate group_key for {group:?}"
        );
        assert!(
            group_i18n.insert(group.i18n_key()),
            "duplicate i18n_key for {group:?}"
        );
        for lang in [Language::En, Language::Vi] {
            let label = group.localized_label(lang);
            assert!(
                !label.trim().is_empty(),
                "empty group label for {group:?} in {lang:?}"
            );
            assert_ne!(
                label,
                group.i18n_key(),
                "missing translation key {} for {lang:?}",
                group.i18n_key()
            );
            assert!(
                label != "Unknown" && label != "Không rõ",
                "unresolved i18n fallback `{label}` for {group:?} ({}) in {lang:?}",
                group.i18n_key()
            );
        }
    }

    let mut seen_sections = BTreeSet::new();
    for section in GuiSection::ALL {
        assert!(
            seen_sections.insert(section),
            "duplicate GuiSection in ALL: {section:?}"
        );
        let mapped = GuiSidebarGroup::from_section(section);
        if matches!(section, GuiSection::Dashboard | GuiSection::Logs) {
            assert_eq!(
                mapped, None,
                "Dashboard top anchor and pinned Logs footer remain ungrouped"
            );
        } else {
            assert!(
                mapped.is_some(),
                "core section {section:?} must map to a GuiSidebarGroup"
            );
        }
        for lang in [Language::En, Language::Vi] {
            let label = section.localized_label(lang);
            assert!(!label.trim().is_empty());
            assert_ne!(label, section.i18n_key());
            assert!(
                label != "Unknown" && label != "Không rõ",
                "unresolved i18n fallback `{label}` for {section:?} ({}) in {lang:?}",
                section.i18n_key()
            );
        }
    }

    for tab in RecoverySubTab::ALL {
        for lang in [Language::En, Language::Vi] {
            let label = tr(lang, tab.i18n_key());
            assert!(!label.trim().is_empty());
            assert_ne!(label, tab.i18n_key());
            assert!(label != "Unknown" && label != "Không rõ");
        }
    }
    for tab in SettingsTab::ALL {
        for lang in [Language::En, Language::Vi] {
            let label = tab.label(lang);
            assert!(!label.trim().is_empty());
            assert_ne!(label, tab.i18n_key());
            assert!(
                label != "Unknown" && label != "Không rõ",
                "unresolved i18n fallback `{label}` for {tab:?} ({}) in {lang:?}",
                tab.i18n_key()
            );
        }
    }
    for view in MonitorSubView::ALL {
        for lang in [Language::En, Language::Vi] {
            let label = view.label(lang);
            assert!(!label.trim().is_empty());
            assert_ne!(label, view.i18n_key());
            assert!(label != "Unknown" && label != "Không rõ");
        }
    }

    // M2 UX/IA invariants: promoted flagship Standard tabs, unbundled Automation sub-tabs,
    // and single canonical home for deduplicated capabilities.
    assert!(
        AgentsSubView::McpSecurity.visible_in(GuiUiMode::Standard),
        "McpSecurity must be visible in Standard mode"
    );
    assert!(
        AgentsSubView::Proposals.visible_in(GuiUiMode::Standard),
        "Proposals must be visible in Standard mode"
    );
    assert!(
        !AgentsSubView::FlightRecorder.visible_in(GuiUiMode::Standard),
        "FlightRecorder remains Power-gated"
    );
    assert!(
        DevCachesSubView::GitHygiene.visible_in(GuiUiMode::Standard),
        "GitHygiene must be visible in Standard mode"
    );
    assert!(
        !DevCachesSubView::DevInfra.visible_in(GuiUiMode::Standard),
        "DevInfra remains Power-gated"
    );
    assert_eq!(
        AutomationSubTab::ALL.len(),
        5,
        "Monitor -> Automation must include relocated Homelab & Fleet sub-tab"
    );
    for tab in AutomationSubTab::ALL {
        for lang in [Language::En, Language::Vi] {
            let label = tr(lang, tab.i18n_key());
            assert!(!label.trim().is_empty());
            assert_ne!(label, tab.i18n_key());
            assert!(label != "Unknown" && label != "Không rõ");
        }
    }

    let gui_views = workspace_root().join("crates/broomie-gui/src/views");
    let disk_insights_src = fs::read_to_string(gui_views.join("disk/insights.rs"))
        .expect("read views/disk/insights.rs");
    for relocated in [
        "render_fleet_overview_card(",
        "render_remote_upgrade_card(",
        "render_smart_story_benchmark_rma_card(",
    ] {
        assert!(
            !disk_insights_src.contains(relocated),
            "Disk -> Insights must not mount relocated/duplicate `{relocated}`"
        );
    }
    let optimize_src =
        fs::read_to_string(gui_views.join("optimize.rs")).expect("read views/optimize.rs");
    assert!(
        !optimize_src.contains("render_privacy_hygiene_section("),
        "Optimize must not mount duplicate PrivacyHygiene panel"
    );
    assert!(
        !optimize_src.contains("render_probalance_card(state"),
        "Optimize must not mount duplicate ProBalance panel"
    );
    let snapshots_src = fs::read_to_string(gui_views.join("recovery/snapshots.rs"))
        .expect("read views/recovery/snapshots.rs");
    assert!(
        !snapshots_src.contains("render_audit_chain_bar("),
        "Recovery -> Snapshots must not mount duplicate AuditChain panel"
    );
}

#[test]
fn v100_static_antiscope_v1x_deferral_and_no_inline_lang_audit() {
    let root = workspace_root();
    let crates_dir = root.join("crates");
    let crate_entries = match fs::read_dir(&crates_dir) {
        Ok(e) => e,
        Err(err) => panic!("failed to read {}: {err}", crates_dir.display()),
    };

    let mut all_src_files = Vec::new();
    for entry in crate_entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => panic!("failed to read crate entry: {err}"),
        };
        let crate_path = entry.path();
        if !crate_path.is_dir() {
            continue;
        }
        let crate_dir_name = crate_path.file_name().and_then(|n| n.to_str());
        let cargo_toml = crate_path.join("Cargo.toml");
        if cargo_toml.is_file() {
            let cargo_text = match fs::read_to_string(&cargo_toml) {
                Ok(t) => t,
                Err(err) => panic!("failed to read {}: {err}", cargo_toml.display()),
            };
            // Anti-scope & offline dependency guard: no OAuth client crates, heavy HTTP clients,
            // or MTP/iOS crates anywhere; minimal pure-Rust `ureq` is strictly confined to
            // `broomie-platform` (`http-client` feature replacing subprocess `curl`).
            for forbidden_dep in ["oauth2", "reqwest", "libmtp", "usbmuxd", "libimobiledevice"] {
                assert!(
                    !cargo_text.contains(forbidden_dep),
                    "{} must not depend on anti-scope crate `{forbidden_dep}`",
                    cargo_toml.display()
                );
            }
            if crate_dir_name != Some("broomie-platform") {
                assert!(
                    !cargo_text.contains("ureq"),
                    "{} must not depend directly on anti-scope crate `ureq` (confined to broomie-platform)",
                    cargo_toml.display()
                );
            }
        }
        let src_dir = crate_path.join("src");
        if src_dir.is_dir() {
            collect_rs_files(&src_dir, &mut all_src_files);
        }
    }
    assert!(
        all_src_files.len() >= 50,
        "expected full workspace crate sources, found only {}",
        all_src_files.len()
    );

    // Exact deferred / prohibited symbols & endpoints across workspace `crates/**/src/**`.
    // Carefully scoped so local `is_cloud_sync_mount_path`, `CloudProvider::{GoogleDrive, OneDrive, Dropbox}`,
    // secret-hygiene `oauth_creds.json` checks, dev `adb` process checks, and `mcp_firewall` do not false-positive.
    let forbidden_code_tokens = [
        // v1.x deferred two-pane diff
        "CompareView",
        "CompareGutter",
        // v1.x deferred BYO OAuth remote cloud / mail API cleanup
        "googleapis.com/drive",
        "googleapis.com/oauth2",
        "graph.microsoft.com",
        "dropboxapi.com",
        "OAuthClient",
        "OAuthFlow",
        "ImapOAuth",
        "GmailOAuth",
        // Anti-scope #1: scareware registry cleaner / fake RAM booster
        "RegistryCleaner",
        "clean_registry",
        "fix_registry",
        "RamBooster",
        "boost_ram",
        "one_click_ram",
        // Anti-scope #2: commercial driver updater
        "DriverUpdater",
        "update_drivers",
        // Anti-scope #3: USB phone MTP / ADB / iOS device manager
        "usbmuxd",
        "libimobiledevice",
        "libmtp",
        "MtpDevice",
        "PhoneManager",
        "AfcClient",
        // Anti-scope #5: kernel AV / kernel outbound blocking firewall
        "KernelFirewall",
        "WfpCallout",
        "PacketFilterDriver",
        // Anti-scope #6: forced AI chatbot sidebar
        "ChatbotSidebar",
        "AiChatbot",
        // Anti-scope #7: 3rd UI platform (Web UI)
        "WebUiServer",
    ];

    for path in &all_src_files {
        let prod_lines = production_source_lines(path);
        let rel = path.strip_prefix(&root).unwrap_or(path);
        let is_gui_or_tui =
            rel.starts_with("crates/broomie-gui/src") || rel.starts_with("crates/broomie-tui/src");

        for (line_no, raw_line) in &prod_lines {
            let code = code_without_line_comment(raw_line);
            for token in forbidden_code_tokens {
                assert!(
                    !code.contains(token),
                    "anti-scope / v1.x deferred token `{token}` found at {}:{line_no}: {raw_line}",
                    rel.display()
                );
            }

            if is_gui_or_tui {
                let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
                assert!(
                    !compact.contains("Language::En=>") && !compact.contains("Language::Vi=>"),
                    "inline Language::(En|Vi) => branch found at {}:{line_no}: {raw_line} (use broomie-i18n instead)",
                    rel.display()
                );
            }
        }
    }
}

#[cfg(feature = "rune-ui")]
mod rendered_gui_audit {
    use std::sync::Arc;

    use broomie_core::{CoreBackend, Language, MockCoreBackend};
    use broomie_gui::preview::audit_runtime_layout;
    use broomie_gui::state::{GuiSection, GuiSidebarGroup, GuiState};
    use broomie_gui::{GuiAdapter, new_headless_runtime};
    use rune::Runtime;

    fn collect_all_texts(rt: &Runtime<GuiState>) -> Vec<String> {
        let mut out = Vec::new();
        for el in rt.elements() {
            if let Some(t) = &el.text {
                out.push(t.clone());
            }
            if let Some(l) = &el.label {
                out.push(l.clone());
            }
        }
        out
    }

    #[test]
    fn v100_gui_renders_5_group_sidebar_update_and_about_without_overflow_en_vi() {
        let viewport = (1280.0_f32, 900.0_f32);
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);

        for lang in [Language::En, Language::Vi] {
            for section in [GuiSection::Update, GuiSection::About] {
                let mut state = adapter.initial_state();
                state.config.lang = lang;
                state.settings_draft.lang = lang;
                state.section = section;

                let mut rt = new_headless_runtime(state, viewport);
                rt.frame(0.0);
                rt.frame(0.05);

                let report = audit_runtime_layout(&rt, viewport);
                assert!(
                    report.total_elements >= 50,
                    "[{lang:?}-{section:?}] expected rich rendered tree, got {}",
                    report.total_elements
                );
                assert_eq!(
                    report.toolbar_count, 1,
                    "[{lang:?}-{section:?}] expected single unified toolbar, got {}",
                    report.toolbar_count
                );
                assert_eq!(
                    report.empty_toolbars, 0,
                    "[{lang:?}-{section:?}] unexpected empty toolbar"
                );
                assert!(
                    report.overflow_elements.is_empty(),
                    "[{lang:?}-{section:?}] horizontal overflow detected: {:#?}",
                    report.overflow_elements
                );
                assert!(
                    report.debug_leak_texts.is_empty(),
                    "[{lang:?}-{section:?}] debug leak detected: {:#?}",
                    report.debug_leak_texts
                );

                // Verify all 14 sidebar nav items, all 5 group headings, and footer without hub-section-tabs or sidebar-status-msg.
                assert!(rt.find("hub-section-tabs").is_none());
                assert!(rt.find("sidebar-status-msg").is_none());
                assert!(rt.find("sidebar-brand").is_some());
                for group in GuiSidebarGroup::ALL {
                    assert!(
                        rt.find(group.group_key()).is_some(),
                        "[{lang:?}] missing sidebar group {}",
                        group.group_key()
                    );
                }
                for nav_sec in GuiSection::ALL {
                    assert!(
                        rt.find(nav_sec.nav_key()).is_some(),
                        "[{lang:?}] missing sidebar section {}",
                        nav_sec.nav_key()
                    );
                }
                assert!(rt.find("sidebar-status-footer").is_some());

                match section {
                    GuiSection::Update => {
                        assert!(rt.find("update-view").is_some());
                        assert!(rt.find("update-hero-card").is_some());
                        assert!(rt.find("settings-auto-check-updates-switch").is_some());
                    }
                    GuiSection::About => {
                        assert!(rt.find("view-about").is_some());
                        assert!(rt.find("settings-env-card").is_some());
                        assert!(rt.find("about-safety-card").is_some());
                        assert!(rt.find("settings-about").is_some());
                        assert!(rt.find("settings-about-brand").is_some());
                        assert!(rt.find("settings-about-brand-mark").is_some());

                        let expected_version = env!("CARGO_PKG_VERSION");
                        let expected_tag = format!("v{expected_version}");
                        let texts = collect_all_texts(&rt);
                        assert!(
                            texts.iter().any(|t| t == expected_version),
                            "[{lang:?}] About must render exact version `{expected_version}`"
                        );
                        assert!(
                            texts.iter().any(|t| t == &expected_tag),
                            "[{lang:?}] Sidebar brand & About hero must render `{expected_tag}`"
                        );
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
}
