#![cfg(feature = "rune-ui")]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::{
    AgentStorageEntry, AgentStorageKind, AgentStorageReport, AiModelEntry, AiModelInventory,
    AiModelRuntime, CleanItem, CleanMethod, CleanerCategory, CloudProviderSummary,
    CloudStorageSummary, DomainStorageEntry, GitHygieneReport, GitRepoBloatInfo, GitWorktreeInfo,
    ProjectActivityStatus, RiskLevel,
};
use broomie_core::platform::CloudProvider;
use broomie_core::{
    BroomieConfig, CoreBackend, CoreEvent, Language, MockCoreBackend, ScanProfile, ScanSummary,
    ThemeKind,
};
use broomie_gui::preview::{audit_runtime_layout, render_runtime_png_cpu};
use broomie_gui::state::{
    AgentStorageSortBy, AiModelSortBy, CleanerSortBy, CleanerSubView, CloudSortBy,
    DevCachesSubView, DevSortBy, DomainSortBy, ExternalSortBy, GitHygieneSortBy, GuiAction,
};
use broomie_gui::{GuiAdapter, GuiHost, GuiSection, GuiState, new_headless_runtime, view_gui};
use rune::{Env, Runtime};

fn click_key(rt: &mut Runtime<GuiState>, key: &str) {
    let Some((x, y)) = rt.find(key) else {
        panic!("expected clickable element with key '{key}'");
    };
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
}

fn click_sort_option(rt: &mut Runtime<GuiState>, bar_key: &str, option_key: &str) {
    click_key(rt, &format!("{bar_key}-trigger"));
    click_key(rt, option_key);
}

fn dispatch_nav(rt: &mut Runtime<GuiState>, action: GuiAction) {
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, action);
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
}

fn collect_texts(rt: &Runtime<GuiState>) -> Vec<String> {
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

#[allow(clippy::too_many_arguments)]
fn mk_clean_item(
    id: &str,
    cleaner_id: &str,
    label: &str,
    path: &str,
    size_bytes: u64,
    file_count: u64,
    category: CleanerCategory,
    risk: RiskLevel,
    method: CleanMethod,
    activity: Option<ProjectActivityStatus>,
) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: cleaner_id.to_string(),
        label: label.to_string(),
        path: PathBuf::from(path),
        allowed_root: None,
        size_bytes,
        file_count,
        category,
        risk,
        method,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }
}

fn sample_full_cleanup_state(theme: ThemeKind, lang: Language) -> GuiState {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    let cfg = BroomieConfig {
        theme,
        lang,
        ..Default::default()
    };
    state.config = cfg.clone();
    state.settings_draft = cfg;

    let items = vec![
        // Standard Cleanup items (unsorted order on purpose)
        mk_clean_item(
            "sys:crash_logs",
            "system.linux",
            "Zeta System Crash Logs",
            "/var/log/crash-reports",
            140 * 1024 * 1024,
            24,
            CleanerCategory::System,
            RiskLevel::Caution,
            CleanMethod::FileDelete,
            None,
        ),
        mk_clean_item(
            "browser:chrome_cache",
            "browser.chrome",
            "Google Chrome GPU & HTTP Cache",
            "/home/dev/.cache/google-chrome/Default/Cache",
            1_480 * 1024 * 1024,
            8_420,
            CleanerCategory::Browser,
            RiskLevel::Safe,
            CleanMethod::FileDelete,
            None,
        ),
        mk_clean_item(
            "app:slack_cache",
            "app.slack",
            "Alpha Slack Desktop Cache",
            "/home/dev/.cache/Slack/Code Cache",
            620 * 1024 * 1024,
            1_350,
            CleanerCategory::App,
            RiskLevel::Moderate,
            CleanMethod::FileDelete,
            None,
        ),
        mk_clean_item(
            "user:thumbnails",
            "system.common",
            "Thumbnail Cache",
            "/home/dev/.cache/thumbnails",
            85 * 1024 * 1024,
            4_120,
            CleanerCategory::System,
            RiskLevel::Safe,
            CleanMethod::FileDelete,
            None,
        ),
        mk_clean_item(
            "privacy:recent",
            "privacy.os",
            "Recent Document History",
            "/home/dev/.local/share/recently-used.xbel",
            12 * 1024 * 1024,
            1,
            CleanerCategory::Privacy,
            RiskLevel::Moderate,
            CleanMethod::FileDelete,
            None,
        ),
        // Cloud Storage items
        mk_clean_item(
            "cloud:dropbox_cache",
            "system.cloud_dehydrate",
            "Dropbox Internal Sync Cache",
            "/home/dev/Dropbox/.dropbox.cache",
            310 * 1024 * 1024,
            420,
            CleanerCategory::System,
            RiskLevel::Safe,
            CleanMethod::FileDelete,
            None,
        ),
        mk_clean_item(
            "cloud:icloud_dmg",
            "system.cloud_dehydrate",
            "iCloud Archive Bundle",
            "/Users/dev/Library/Mobile Documents/com~apple~CloudDocs/sdk.dmg",
            1_950 * 1024 * 1024,
            1,
            CleanerCategory::System,
            RiskLevel::Moderate,
            CleanMethod::CloudDehydrate,
            None,
        ),
        mk_clean_item(
            "cloud:onedrive_vid",
            "system.cloud_dehydrate",
            "OneDrive Recorded Demo",
            "/Users/dev/Library/CloudStorage/OneDrive/demo.mov",
            740 * 1024 * 1024,
            1,
            CleanerCategory::System,
            RiskLevel::Safe,
            CleanMethod::CloudDehydrate,
            None,
        ),
        // Developer Cleanup items (Global & Project)
        mk_clean_item(
            "dev:rust_registry",
            "dev.rust",
            "Cargo Registry Cache",
            "/home/dev/.cargo/registry/cache",
            920 * 1024 * 1024,
            2_100,
            CleanerCategory::DevGlobal,
            RiskLevel::Safe,
            CleanMethod::FileDelete,
            None,
        ),
        mk_clean_item(
            "dev:docker_buildkit",
            "dev.vm_compact",
            "Container VM & Lima Build Cache",
            "/var/lib/docker/buildkit",
            6_400 * 1024 * 1024,
            180,
            CleanerCategory::DevGlobal,
            RiskLevel::Caution,
            CleanMethod::CliCommand {
                program: "docker".to_string(),
                args: vec!["builder".to_string(), "prune".to_string(), "-f".to_string()],
            },
            None,
        ),
        mk_clean_item(
            "dev:go_mod",
            "dev.go",
            "Go Build & Module Cache",
            "/home/dev/.cache/go-build",
            2_850 * 1024 * 1024,
            14_300,
            CleanerCategory::DevGlobal,
            RiskLevel::Safe,
            CleanMethod::FileDelete,
            None,
        ),
        mk_clean_item(
            "dev:node_proj",
            "dev.nodejs",
            "Alpha Web App node_modules",
            "/home/dev/Work/alpha-web/node_modules",
            1_420 * 1024 * 1024,
            19_500,
            CleanerCategory::DevProject,
            RiskLevel::Moderate,
            CleanMethod::FileDelete,
            Some(ProjectActivityStatus::Stale { idle_days: 45 }),
        ),
    ];

    let total_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
    state.sync_scan_summary(ScanSummary {
        profile: ScanProfile::Dev,
        items,
        total_bytes,
        selected_bytes: 0,
        duration_ms: 15,
    });

    // External Volume items
    state.external_volume_root = Some(PathBuf::from("/Volumes/BackupSSD"));
    state.external_items = vec![
        mk_clean_item(
            "ext:ds_store",
            "system.external",
            ".DS_Store metadata",
            "/Volumes/BackupSSD/.DS_Store",
            64 * 1024,
            32,
            CleanerCategory::System,
            RiskLevel::Safe,
            CleanMethod::FileDelete,
            None,
        ),
        mk_clean_item(
            "ext:spotlight",
            "system.external",
            ".Spotlight-V100 index",
            "/Volumes/BackupSSD/.Spotlight-V100",
            96 * 1024 * 1024,
            8,
            CleanerCategory::System,
            RiskLevel::Safe,
            CleanMethod::FileDelete,
            None,
        ),
        mk_clean_item(
            "ext:appledouble",
            "system.external",
            "._* AppleDouble forks",
            "/Volumes/BackupSSD/._archive",
            4 * 1024 * 1024,
            120,
            CleanerCategory::System,
            RiskLevel::Safe,
            CleanMethod::FileDelete,
            None,
        ),
    ];

    // Domain Privacy
    state.browser_domains = vec![
        DomainStorageEntry {
            domain: "zeta-tracker.example.com".to_string(),
            browsers: vec!["Safari".to_string()],
            cookie_count: 84,
            history_count: 12,
            local_storage_bytes: 1_500_000,
            indexed_db_bytes: 4_000_000,
            service_worker_bytes: 0,
            total_bytes: 5_500_000,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        },
        DomainStorageEntry {
            domain: "github.com".to_string(),
            browsers: vec!["Chrome".to_string(), "Firefox".to_string()],
            cookie_count: 32,
            history_count: 310,
            local_storage_bytes: 2_000_000,
            indexed_db_bytes: 18_000_000,
            service_worker_bytes: 2_000_000,
            total_bytes: 22_000_000,
            is_allowlisted: true,
            is_suggested_login: true,
            has_long_lived_auth_cookie: false,
        },
        DomainStorageEntry {
            domain: "analytics.alpha.io".to_string(),
            browsers: vec!["Brave".to_string()],
            cookie_count: 195,
            history_count: 4,
            local_storage_bytes: 500_000,
            indexed_db_bytes: 1_000_000,
            service_worker_bytes: 0,
            total_bytes: 1_500_000,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        },
    ];

    // Cloud Storage summary
    state.cloud_storage = Some(CloudStorageSummary {
        providers: vec![
            CloudProviderSummary {
                provider: CloudProvider::ICloud,
                hydrated_bytes: 1_950 * 1024 * 1024,
                hydrated_files: 1,
                dataless_placeholders: 420,
                cache_bytes: 0,
                roots: vec![PathBuf::from(
                    "/Users/dev/Library/Mobile Documents/com~apple~CloudDocs",
                )],
            },
            CloudProviderSummary {
                provider: CloudProvider::OneDrive,
                hydrated_bytes: 740 * 1024 * 1024,
                hydrated_files: 1,
                dataless_placeholders: 120,
                cache_bytes: 0,
                roots: vec![PathBuf::from("/Users/dev/Library/CloudStorage/OneDrive")],
            },
            CloudProviderSummary {
                provider: CloudProvider::Dropbox,
                hydrated_bytes: 0,
                hydrated_files: 0,
                dataless_placeholders: 0,
                cache_bytes: 310 * 1024 * 1024,
                roots: vec![PathBuf::from("/home/dev/Dropbox")],
            },
        ],
        total_hydrated_bytes: 2_690 * 1024 * 1024,
        total_hydrated_files: 2,
        total_dataless_placeholders: 540,
        total_cache_bytes: 310 * 1024 * 1024,
    });

    // AI Models, Agent Storage, Git Hygiene
    state.apply_event(CoreEvent::AiModelsReady(Box::new(AiModelInventory {
        models: vec![
            AiModelEntry {
                id: "ai:llama3".to_string(),
                runtime: AiModelRuntime::Ollama,
                model_name: "llama3:8b".to_string(),
                quant: Some("Q4_K_M".to_string()),
                size_bytes: 4_800_000_000,
                last_used: None,
                path: PathBuf::from("/home/dev/.ollama/models/llama3"),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: false,
            },
            AiModelEntry {
                id: "ai:deepseek".to_string(),
                runtime: AiModelRuntime::LmStudio,
                model_name: "deepseek-r1:14b".to_string(),
                quant: Some("Q5_K_M".to_string()),
                size_bytes: 9_600_000_000,
                last_used: None,
                path: PathBuf::from("/home/dev/.lmstudio/models/deepseek"),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: false,
            },
        ],
        orphan_blobs: Vec::new(),
        duplicate_clusters: Vec::new(),
        total_bytes: 14_400_000_000,
        orphan_bytes: 0,
        duplicate_reclaimable_bytes: 0,
    })));
    state.apply_event(CoreEvent::AgentStorageReady(Box::new(AgentStorageReport {
        entries: vec![
            AgentStorageEntry {
                id: "ag:codex".to_string(),
                agent_name: "Codex".to_string(),
                kind: AgentStorageKind::CodexLogs,
                path: PathBuf::from("/home/dev/.codex/logs"),
                size_bytes: 110_000_000,
                item_count: 85,
                age_days: 42,
                safe_action_hint: "Trash stale logs".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:claude".to_string(),
                agent_name: "Claude Code".to_string(),
                kind: AgentStorageKind::ClaudeTranscripts,
                path: PathBuf::from("/home/dev/.claude/projects"),
                size_bytes: 540_000_000,
                item_count: 140,
                age_days: 6,
                safe_action_hint: "Trash old transcripts".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
        ],
        total_bytes: 650_000_000,
        advisories: Vec::new(),
    })));
    let repo_root = PathBuf::from("/home/dev/Work/broomie");
    state.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
        repos: vec![GitRepoBloatInfo {
            repo_root: repo_root.clone(),
            git_dir_bytes: 420_000_000,
            objects_bytes: 390_000_000,
            lfs_bytes: 0,
            loose_objects_estimate: 120,
            is_dirty: false,
            untracked_count: 0,
            stash_count: 0,
            branch: Some("main".to_string()),
            recommendations: vec!["git gc --prune=now".to_string()],
            ..Default::default()
        }],
        worktrees: vec![
            GitWorktreeInfo {
                repo_root: repo_root.clone(),
                worktree_name: "wt-clean-small".to_string(),
                worktree_path: PathBuf::from("/home/dev/.claude/worktrees/wt-clean-small"),
                gitdir_admin_path: repo_root.join(".git/worktrees/wt-clean-small"),
                size_bytes: 24_000_000,
                branch: Some("feat/small".to_string()),
                ..Default::default()
            },
            GitWorktreeInfo {
                repo_root: repo_root.clone(),
                worktree_name: "wt-dirty-large".to_string(),
                worktree_path: PathBuf::from("/home/dev/.claude/worktrees/wt-dirty-large"),
                gitdir_admin_path: repo_root.join(".git/worktrees/wt-dirty-large"),
                size_bytes: 180_000_000,
                branch: Some("feat/large".to_string()),
                is_dirty: true,
                dirty_count: 3,
                ..Default::default()
            },
        ],
        total_bloated_git_bytes: 420_000_000,
        total_orphaned_worktree_bytes: 0,
    })));

    state
}

#[test]
fn cleaner_sort_pills_selection_inspector_and_keyboard_nav_stay_stable() {
    let mut state = sample_full_cleanup_state(ThemeKind::Adaptive, Language::En);
    state.section = GuiSection::Cleaner;
    state.cleaner_subview = CleanerSubView::CachesJunk;

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);

    // Default sort is Size Desc: cloud:icloud_dmg (1.95G) > browser:chrome_cache (1.48G) > ...
    assert_eq!(rt.state.cleaner_sort_by, CleanerSortBy::Size);
    assert!(rt.state.cleaner_sort_desc);
    assert!(rt.find("cleaner-sort-bar").is_some());
    assert_eq!(rt.state.filtered_cleaner_items()[0].id, "cloud:icloud_dmg");

    // Select a specific item by checkbox and inspect another by row click
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::ToggleCleanItem("app:slack_cache".to_string()),
        );
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::InspectCleanerItem("sys:crash_logs".to_string()),
        );
    });
    rt.frame(0.0);
    let selected_bytes_before = rt.state.cleaner_selection_stats().section_selected_bytes;
    assert_eq!(selected_bytes_before, 620 * 1024 * 1024);

    // Click Sort by Name -> defaults to Asc ("Alpha Slack Desktop Cache" first)
    click_sort_option(&mut rt, "cleaner-sort-bar", "cleaner-sort-name");
    assert_eq!(rt.state.cleaner_sort_by, CleanerSortBy::Name);
    assert!(!rt.state.cleaner_sort_desc);
    assert_eq!(rt.state.filtered_cleaner_items()[0].id, "app:slack_cache");
    // Selection and inspected item stay bound to their stable IDs
    assert!(rt.state.selected_clean_ids.contains("app:slack_cache"));
    assert_eq!(
        rt.state.cleaner_selection_stats().section_selected_bytes,
        selected_bytes_before
    );
    assert_eq!(
        rt.state.selected_cleaner_item_id.as_deref(),
        Some("sys:crash_logs")
    );

    // Clicking direction toggle flips direction to Desc ("Zeta System Crash Logs" first)
    click_key(&mut rt, "cleaner-sort-dir-btn");
    assert!(rt.state.cleaner_sort_desc);
    assert_eq!(rt.state.filtered_cleaner_items()[0].id, "sys:crash_logs");

    // Click Risk -> Asc (Safe first, largest Safe first: browser:chrome_cache)
    click_sort_option(&mut rt, "cleaner-sort-bar", "cleaner-sort-risk");
    assert_eq!(rt.state.cleaner_sort_by, CleanerSortBy::Risk);
    assert!(!rt.state.cleaner_sort_desc);
    assert_eq!(
        rt.state.filtered_cleaner_items()[0].id,
        "browser:chrome_cache"
    );
    // Toggle dir -> Caution first (sys:crash_logs)
    click_key(&mut rt, "cleaner-sort-dir-btn");
    assert!(rt.state.cleaner_sort_desc);
    assert_eq!(rt.state.filtered_cleaner_items()[0].id, "sys:crash_logs");

    // Click Category -> Asc (App first: app:slack_cache)
    click_sort_option(&mut rt, "cleaner-sort-bar", "cleaner-sort-category");
    assert_eq!(rt.state.cleaner_sort_by, CleanerSortBy::Category);
    assert!(!rt.state.cleaner_sort_desc);
    assert_eq!(rt.state.filtered_cleaner_items()[0].id, "app:slack_cache");

    // Switch to Size Asc via Size menu item (Desc) + Dir toggle (Asc) -> smallest item first
    click_sort_option(&mut rt, "cleaner-sort-bar", "cleaner-sort-size");
    assert!(rt.state.cleaner_sort_desc);
    click_key(&mut rt, "cleaner-sort-dir-btn");
    assert!(!rt.state.cleaner_sort_desc);
    assert_eq!(rt.state.filtered_cleaner_items()[0].id, "privacy:recent");

    // Keyboard nav (j -> Space -> Enter) must target NEW sorted item 0 ("privacy:recent")!
    rt.update(|s, _| {
        s.widgets.inspector_pane.set_open(false);
    });
    dispatch_nav(&mut rt, GuiAction::KeyboardNavMove(1));
    dispatch_nav(&mut rt, GuiAction::KeyboardNavToggle);
    assert!(rt.state.selected_clean_ids.contains("privacy:recent"));
    dispatch_nav(&mut rt, GuiAction::KeyboardNavActivate);
    assert_eq!(
        rt.state.selected_cleaner_item_id.as_deref(),
        Some("privacy:recent")
    );
    assert!(rt.state.widgets.inspector_pane.is_open());

    // UserCache tab renders the same sort bar and respects sort order
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetCleanerSubView(CleanerSubView::UserCache),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("cleaner-sort-bar").is_some());
    assert_eq!(rt.state.filtered_cleaner_items()[0].id, "user:thumbnails");
    click_key(&mut rt, "cleaner-sort-dir-btn");
    assert_eq!(rt.state.filtered_cleaner_items()[0].id, "app:slack_cache");

    // External Volume tab renders external-sort-bar and sorts by Size / Name / Files
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetCleanerSubView(CleanerSubView::ExternalVolume),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("external-sort-bar").is_some());
    assert_eq!(rt.state.sorted_external_items()[0].id, "ext:spotlight");
    click_sort_option(&mut rt, "external-sort-bar", "external-sort-files");
    assert_eq!(rt.state.external_sort_by, ExternalSortBy::Files);
    assert!(rt.state.external_sort_desc);
    assert_eq!(rt.state.sorted_external_items()[0].id, "ext:appledouble");
    click_key(&mut rt, "external-sort-dir-btn");
    assert!(!rt.state.external_sort_desc);
    assert_eq!(rt.state.sorted_external_items()[0].id, "ext:spotlight");
}

#[test]
fn domain_and_cloud_sort_controls_preserve_selection_and_inspector() {
    let mut state = sample_full_cleanup_state(ThemeKind::Adaptive, Language::En);
    state.section = GuiSection::Cleaner;
    state.cleaner_subview = CleanerSubView::DomainPrivacy;

    let mut rt = new_headless_runtime(state, (1280.0, 1200.0));
    rt.frame(0.0);

    // Domain Privacy: select + inspect github.com, then re-sort
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleDomainSelection("github.com".into()));
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SelectBrowserDomain(Some("github.com".into())),
        );
    });
    rt.frame(0.0);

    assert_eq!(rt.state.domain_sort_by, DomainSortBy::Size);
    assert!(rt.state.domain_sort_desc);
    assert_eq!(rt.state.filtered_browser_domains()[0].domain, "github.com");

    click_sort_option(
        &mut rt,
        "browser-domain-sort-pills",
        "browser-domain-sort-browser",
    );
    assert_eq!(rt.state.domain_sort_by, DomainSortBy::Browser);
    assert!(!rt.state.domain_sort_desc);
    assert_eq!(
        rt.state.filtered_browser_domains()[0].domain,
        "analytics.alpha.io"
    );
    // Selection and inspector still point to github.com
    assert!(rt.state.selected_browser_domains.contains("github.com"));
    assert_eq!(
        rt.state.selected_browser_domain.as_deref(),
        Some("github.com")
    );

    click_key(&mut rt, "browser-domain-sort-dir-btn");
    assert!(rt.state.domain_sort_desc);
    assert_eq!(
        rt.state.filtered_browser_domains()[0].domain,
        "zeta-tracker.example.com"
    );

    // Keyboard nav on sorted Domain Privacy list targets row 0 ("zeta-tracker.example.com")
    rt.update(|s, _| {
        s.widgets.inspector_pane.set_open(false);
    });
    dispatch_nav(&mut rt, GuiAction::KeyboardNavMove(1));
    dispatch_nav(&mut rt, GuiAction::KeyboardNavToggle);
    assert!(
        rt.state
            .selected_browser_domains
            .contains("zeta-tracker.example.com")
    );
    dispatch_nav(&mut rt, GuiAction::KeyboardNavActivate);
    assert_eq!(
        rt.state.selected_browser_domain.as_deref(),
        Some("zeta-tracker.example.com")
    );
    assert!(rt.state.widgets.inspector_pane.is_open());

    // Cloud Storage tab
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetCleanerSubView(CleanerSubView::CloudStorage),
        );
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::ToggleCleanItem("cloud:onedrive_vid".into()),
        );
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::InspectCleanerItem("cloud:icloud_dmg".into()),
        );
    });
    rt.frame(0.0);

    assert!(rt.find("cloud-sort-bar").is_some());
    assert_eq!(rt.state.cloud_sort_by, CloudSortBy::Size);
    assert!(rt.state.cloud_sort_desc);
    assert_eq!(
        rt.state.filtered_cloud_clean_items()[0].id,
        "cloud:icloud_dmg"
    );

    click_sort_option(&mut rt, "cloud-sort-bar", "cloud-sort-provider");
    assert_eq!(rt.state.cloud_sort_by, CloudSortBy::Provider);
    assert!(!rt.state.cloud_sort_desc);
    assert_eq!(
        rt.state.filtered_cloud_clean_items()[0].id,
        "cloud:dropbox_cache"
    );
    assert!(rt.state.selected_clean_ids.contains("cloud:onedrive_vid"));
    assert_eq!(
        rt.state.selected_cleaner_item_id.as_deref(),
        Some("cloud:icloud_dmg")
    );

    click_sort_option(&mut rt, "cloud-sort-bar", "cloud-sort-status");
    assert_eq!(rt.state.cloud_sort_by, CloudSortBy::Status);
    assert!(!rt.state.cloud_sort_desc);
    assert_eq!(
        rt.state.filtered_cloud_clean_items()[0].id,
        "cloud:icloud_dmg"
    );
    click_key(&mut rt, "cloud-sort-dir-btn");
    assert!(rt.state.cloud_sort_desc);
    assert_eq!(
        rt.state.filtered_cloud_clean_items()[0].id,
        "cloud:dropbox_cache"
    );
}

#[test]
fn dev_caches_and_subtabs_sort_controls_preserve_selection_and_inspector() {
    let mut state = sample_full_cleanup_state(ThemeKind::Adaptive, Language::En);
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::DevCaches;

    let mut rt = new_headless_runtime(state, (1280.0, 1100.0));
    rt.frame(0.0);

    // Default Dev Caches sort is Size Desc -> Docker (6.4G) first
    assert!(rt.find("dev-sort-bar").is_some());
    assert_eq!(rt.state.dev_sort_by, DevSortBy::Size);
    assert!(rt.state.dev_sort_desc);
    assert_eq!(
        rt.state.filtered_dev_cache_items()[0].id,
        "dev:docker_buildkit"
    );

    // Select & inspect stable IDs
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleCleanItem("dev:go_mod".into()));
        GuiHost::dispatch_action(s, tx, GuiAction::InspectDevItem("dev:rust_registry".into()));
    });
    rt.frame(0.0);

    // Sort by Name Asc -> "Alpha Web App node_modules" first
    click_sort_option(&mut rt, "dev-sort-bar", "dev-sort-name");
    assert_eq!(rt.state.dev_sort_by, DevSortBy::Name);
    assert!(!rt.state.dev_sort_desc);
    assert_eq!(rt.state.filtered_dev_cache_items()[0].id, "dev:node_proj");
    assert!(rt.state.selected_clean_ids.contains("dev:go_mod"));
    assert_eq!(
        rt.state.selected_dev_item_id.as_deref(),
        Some("dev:rust_registry")
    );

    // Sort by Risk Asc -> Safe (largest Safe = Go 2.85G)
    click_sort_option(&mut rt, "dev-sort-bar", "dev-sort-risk");
    assert_eq!(rt.state.dev_sort_by, DevSortBy::Risk);
    assert!(!rt.state.dev_sort_desc);
    assert_eq!(rt.state.filtered_dev_cache_items()[0].id, "dev:go_mod");

    // Sort by Ecosystem Asc -> docker-vm first
    click_sort_option(&mut rt, "dev-sort-bar", "dev-sort-ecosystem");
    assert_eq!(rt.state.dev_sort_by, DevSortBy::Ecosystem);
    assert!(!rt.state.dev_sort_desc);
    assert_eq!(
        rt.state.filtered_dev_cache_items()[0].id,
        "dev:docker_buildkit"
    );
    click_key(&mut rt, "dev-sort-dir-btn");
    assert!(rt.state.dev_sort_desc);
    assert_eq!(
        rt.state.filtered_dev_cache_items()[0].id,
        "dev:rust_registry"
    );

    // Keyboard nav on sorted Dev Caches targets row 0 ("dev:rust_registry")
    rt.update(|s, _| {
        s.widgets.inspector_pane.set_open(false);
    });
    dispatch_nav(&mut rt, GuiAction::KeyboardNavMove(1));
    dispatch_nav(&mut rt, GuiAction::KeyboardNavToggle);
    assert!(rt.state.selected_clean_ids.contains("dev:rust_registry"));
    dispatch_nav(&mut rt, GuiAction::KeyboardNavActivate);
    assert_eq!(
        rt.state.selected_dev_item_id.as_deref(),
        Some("dev:rust_registry")
    );
    assert!(rt.state.widgets.inspector_pane.is_open());

    // AI Models subtab sort
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetDevCachesSubView(DevCachesSubView::AiModels),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("ai-models-sort-bar").is_some());
    assert_eq!(rt.state.sorted_ai_models()[0].id, "ai:deepseek");
    click_sort_option(&mut rt, "ai-models-sort-bar", "ai-models-sort-runtime");
    assert_eq!(rt.state.ai_model_sort_by, AiModelSortBy::Runtime);
    click_key(&mut rt, "ai-models-sort-dir-btn");
    assert!(rt.state.ai_model_sort_desc);
    assert_eq!(rt.state.sorted_ai_models()[0].id, "ai:llama3");

    // Agent Storage subtab sort
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetDevCachesSubView(DevCachesSubView::AgentStorage),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("agent-storage-sort-bar").is_some());
    assert_eq!(rt.state.sorted_agent_storage_entries()[0].id, "ag:claude");
    click_sort_option(&mut rt, "agent-storage-sort-bar", "agent-storage-sort-age");
    assert_eq!(rt.state.agent_storage_sort_by, AgentStorageSortBy::Age);
    assert!(rt.state.agent_storage_sort_desc);
    assert_eq!(rt.state.sorted_agent_storage_entries()[0].id, "ag:codex");

    // Git Hygiene subtab sort
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetDevCachesSubView(DevCachesSubView::GitHygiene),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("git-hygiene-sort-bar").is_some());
    assert_eq!(
        rt.state.sorted_git_worktrees()[0].worktree_name,
        "wt-dirty-large"
    );
    click_sort_option(&mut rt, "git-hygiene-sort-bar", "git-hygiene-sort-status");
    assert_eq!(rt.state.git_hygiene_sort_by, GitHygieneSortBy::Status);
    assert!(!rt.state.git_hygiene_sort_desc);
    assert_eq!(
        rt.state.sorted_git_worktrees()[0].worktree_name,
        "wt-clean-small"
    );
}

#[test]
fn all_cleanup_views_with_sort_bars_zero_overflow_across_viewports_themes_and_locales() {
    let viewports = [
        ("960x620", (960.0_f32, 620.0_f32)),
        ("1280x820", (1280.0, 820.0)),
    ];
    let themes = [
        ("dark", ThemeKind::Adaptive, true),
        ("light", ThemeKind::StudioLight, false),
    ];
    let langs = [("en", Language::En), ("vi", Language::Vi)];

    let cleaner_tabs = [
        ("caches", CleanerSubView::CachesJunk, "cleaner-sort-bar"),
        ("user_cache", CleanerSubView::UserCache, "cleaner-sort-bar"),
        (
            "domains",
            CleanerSubView::DomainPrivacy,
            "browser-domain-sort-pills",
        ),
        ("cloud", CleanerSubView::CloudStorage, "cloud-sort-bar"),
        (
            "external",
            CleanerSubView::ExternalVolume,
            "external-sort-bar",
        ),
    ];
    let dev_tabs = [
        ("dev_caches", DevCachesSubView::DevCaches, "dev-sort-bar"),
        (
            "ai_models",
            DevCachesSubView::AiModels,
            "ai-models-sort-bar",
        ),
        (
            "agent_storage",
            DevCachesSubView::AgentStorage,
            "agent-storage-sort-bar",
        ),
        (
            "git_hygiene",
            DevCachesSubView::GitHygiene,
            "git-hygiene-sort-bar",
        ),
    ];

    for (vp_name, viewport) in viewports {
        for (theme_name, theme_kind, dark) in themes {
            for (lang_name, lang) in langs {
                for (tab_name, subview, expected_sort_key) in cleaner_tabs {
                    let mut state = sample_full_cleanup_state(theme_kind, lang);
                    state.section = GuiSection::Cleaner;
                    state.cleaner_subview = subview;
                    if subview == CleanerSubView::ExternalVolume {
                        state.cleaner_category_filter =
                            broomie_gui::state::CleanerCategoryFilter::ExternalVolume;
                    }
                    let mut rt = Runtime::new(
                        state,
                        view_gui,
                        viewport,
                        Env {
                            system_dark: dark,
                            scale: 1.0,
                        },
                    );
                    rt.frame(0.0);
                    rt.frame(0.05);
                    let tag = format!("cleaner-{tab_name}-{vp_name}-{theme_name}-{lang_name}");
                    assert!(
                        rt.find(expected_sort_key).is_some(),
                        "[{tag}] missing sort bar key '{expected_sort_key}'"
                    );
                    let audit = audit_runtime_layout(&rt, viewport);
                    assert_eq!(audit.toolbar_count, 1, "[{tag}] expected 1 toolbar");
                    assert_eq!(audit.empty_toolbars, 0, "[{tag}] expected 0 empty toolbars");
                    assert!(
                        audit.overflow_elements.is_empty(),
                        "[{tag}] overflow: {:#?}",
                        audit.overflow_elements
                    );
                    assert!(
                        audit.debug_leak_texts.is_empty(),
                        "[{tag}] debug leaks: {:#?}",
                        audit.debug_leak_texts
                    );
                    if lang == Language::Vi {
                        let texts = collect_texts(&rt);
                        let expected_vi =
                            broomie_i18n::tr(Language::Vi, "gui.filter.sort_direction_desc");
                        let leaked_en =
                            broomie_i18n::tr(Language::En, "gui.filter.sort_direction_desc");
                        assert!(
                            texts.iter().any(|t| t == expected_vi),
                            "[{tag}] missing Vietnamese sort dir label '{expected_vi}'"
                        );
                        assert!(
                            !texts
                                .iter()
                                .any(|t| t == leaked_en || t == "↓ Desc" || t == "↑ Asc"),
                            "[{tag}] English sort direction leaked into VI"
                        );
                    }
                }

                for (tab_name, subview, expected_sort_key) in dev_tabs {
                    let mut state = sample_full_cleanup_state(theme_kind, lang);
                    state.section = GuiSection::DevCaches;
                    state.dev_caches_subview = subview;
                    let mut rt = Runtime::new(
                        state,
                        view_gui,
                        viewport,
                        Env {
                            system_dark: dark,
                            scale: 1.0,
                        },
                    );
                    rt.frame(0.0);
                    rt.frame(0.05);
                    let tag = format!("dev-{tab_name}-{vp_name}-{theme_name}-{lang_name}");
                    assert!(
                        rt.find(expected_sort_key).is_some(),
                        "[{tag}] missing sort bar key '{expected_sort_key}'"
                    );
                    let audit = audit_runtime_layout(&rt, viewport);
                    assert_eq!(audit.toolbar_count, 1, "[{tag}] expected 1 toolbar");
                    assert_eq!(audit.empty_toolbars, 0, "[{tag}] expected 0 empty toolbars");
                    assert!(
                        audit.overflow_elements.is_empty(),
                        "[{tag}] overflow: {:#?}",
                        audit.overflow_elements
                    );
                    assert!(
                        audit.debug_leak_texts.is_empty(),
                        "[{tag}] debug leaks: {:#?}",
                        audit.debug_leak_texts
                    );
                    if lang == Language::Vi {
                        let texts = collect_texts(&rt);
                        let expected_vi =
                            broomie_i18n::tr(Language::Vi, "gui.filter.sort_direction_desc");
                        let leaked_en =
                            broomie_i18n::tr(Language::En, "gui.filter.sort_direction_desc");
                        assert!(
                            texts.iter().any(|t| t == expected_vi),
                            "[{tag}] missing Vietnamese sort dir label '{expected_vi}'"
                        );
                        assert!(
                            !texts
                                .iter()
                                .any(|t| t == leaked_en || t == "↓ Desc" || t == "↑ Asc"),
                            "[{tag}] English sort direction leaked into VI"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn dump_cleanup_sort_screenshots_when_env_set() {
    let Ok(out_dir) = std::env::var("BROOMIE_CLEANUP_SORT_SNAP_DIR") else {
        return;
    };
    let out = PathBuf::from(out_dir);

    struct SnapCase {
        filename: &'static str,
        section: GuiSection,
        cleaner_sv: Option<CleanerSubView>,
        dev_sv: Option<DevCachesSubView>,
        theme: ThemeKind,
        dark: bool,
        lang: Language,
        viewport: (f32, f32),
    }

    let cases = [
        SnapCase {
            filename: "cleanup_system_junk_dark.png",
            section: GuiSection::Cleaner,
            cleaner_sv: Some(CleanerSubView::CachesJunk),
            dev_sv: None,
            theme: ThemeKind::Adaptive,
            dark: true,
            lang: Language::En,
            viewport: (1280.0, 820.0),
        },
        SnapCase {
            filename: "cleanup_system_junk_light_vi.png",
            section: GuiSection::Cleaner,
            cleaner_sv: Some(CleanerSubView::CachesJunk),
            dev_sv: None,
            theme: ThemeKind::StudioLight,
            dark: false,
            lang: Language::Vi,
            viewport: (1280.0, 820.0),
        },
        SnapCase {
            filename: "cleanup_domain_privacy_dark.png",
            section: GuiSection::Cleaner,
            cleaner_sv: Some(CleanerSubView::DomainPrivacy),
            dev_sv: None,
            theme: ThemeKind::Adaptive,
            dark: true,
            lang: Language::En,
            viewport: (1280.0, 820.0),
        },
        SnapCase {
            filename: "cleanup_cloud_storage_light.png",
            section: GuiSection::Cleaner,
            cleaner_sv: Some(CleanerSubView::CloudStorage),
            dev_sv: None,
            theme: ThemeKind::StudioLight,
            dark: false,
            lang: Language::En,
            viewport: (1280.0, 820.0),
        },
        SnapCase {
            filename: "cleanup_dev_caches_dark.png",
            section: GuiSection::DevCaches,
            cleaner_sv: None,
            dev_sv: Some(DevCachesSubView::DevCaches),
            theme: ThemeKind::Adaptive,
            dark: true,
            lang: Language::En,
            viewport: (1280.0, 820.0),
        },
        SnapCase {
            filename: "cleanup_dev_caches_light_narrow_vi.png",
            section: GuiSection::DevCaches,
            cleaner_sv: None,
            dev_sv: Some(DevCachesSubView::DevCaches),
            theme: ThemeKind::StudioLight,
            dark: false,
            lang: Language::Vi,
            viewport: (960.0, 620.0),
        },
    ];

    for case in cases {
        let mut state = sample_full_cleanup_state(case.theme, case.lang);
        state.section = case.section;
        if let Some(sv) = case.cleaner_sv {
            state.cleaner_subview = sv;
        }
        if let Some(sv) = case.dev_sv {
            state.dev_caches_subview = sv;
        }
        let mut rt = Runtime::new(
            state,
            view_gui,
            case.viewport,
            Env {
                system_dark: case.dark,
                scale: 1.0,
            },
        );
        let path = out.join(case.filename);
        let (w, h) = render_runtime_png_cpu(&mut rt, &path).expect("render png");
        let audit = audit_runtime_layout(&rt, case.viewport);
        eprintln!(
            "[{}] {w}x{h} els={} toolbars={} overflows={} leaks={}",
            case.filename,
            audit.total_elements,
            audit.toolbar_count,
            audit.overflow_elements.len(),
            audit.debug_leak_texts.len()
        );
        assert!(
            audit.overflow_elements.is_empty(),
            "[{}] overflow: {:#?}",
            case.filename,
            audit.overflow_elements
        );
    }
}
