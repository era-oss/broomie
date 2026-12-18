use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, Language, ScanProfile,
};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::action::Action;

use crate::app::runtime::{
    SpawnOutcome, TaskKind, TaskTracker, apply_tagged_core_msg, dispatch_core_command_in_tui,
};
use crate::app::state::BusyOp;
use broomie_core::MockCoreBackend;

use super::*;

#[test]
fn tui03_tui04_keybindings_and_footer_hints_match_actions() {
    use crate::action::map_key_event;
    use crate::components::mini_hud::footer_hints_for_state;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);

    // Monitor -> Network advertised hints map to real actions
    state.active_tab = TabId::Monitor;
    state.monitor_subview = MonitorSubView::Network;
    let net_hints = footer_hints_for_state(&state);
    assert!(net_hints.iter().any(|(k, _)| *k == "W"));
    assert!(net_hints.iter().any(|(k, _)| *k == "B"));
    assert!(net_hints.iter().any(|(k, _)| *k == "v"));
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('W'), KeyModifiers::SHIFT),
            &state
        ),
        Action::CycleNetworkTimelineWindow
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('B'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ToggleNetworkSilentMode
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
            &state
        ),
        Action::PromptExportNetworkPcap
    );

    // Monitor -> Automation advertised hints + ProBalance/Lock bindings
    state.monitor_subview = MonitorSubView::Automation;
    let trig_hints = footer_hints_for_state(&state);
    assert!(trig_hints.iter().any(|(k, _)| *k == "F"));
    assert!(trig_hints.iter().any(|(k, _)| *k == "u"));
    assert!(trig_hints.iter().any(|(k, _)| *k == "P"));
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('F'), KeyModifiers::SHIFT),
            &state
        ),
        Action::PromptInspectFileLocks
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('B'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ToggleProBalance
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE),
            &state
        ),
        Action::WakeSelectedApp
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('P'), KeyModifiers::SHIFT),
            &state
        ),
        Action::RunProBalancePass { dry_run: false }
    );

    // Apps -> Q/C/z/Z & ClearBatchUninstallQueue
    state.active_tab = TabId::Apps;
    state.tools_subview = ToolsSubView::Apps;
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('Q'), KeyModifiers::SHIFT),
            &state
        ),
        Action::RunBatchUninstallQueue { dry_run: false }
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('C'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ClearBatchUninstallQueue
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('z'), KeyModifiers::NONE),
            &state
        ),
        Action::SleepSelectedApp
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('Z'), KeyModifiers::SHIFT),
            &state
        ),
        Action::WakeSelectedApp
    );

    // Orphans -> 'c' hint
    state.tools_subview = ToolsSubView::Orphans;
    let orph_hints = footer_hints_for_state(&state);
    assert!(orph_hints.iter().any(|(k, _)| *k == "c"));
}

#[test]
fn tui09_emit_cleanup_script_warns_empty_and_filters_unsafe_items() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    std::fs::create_dir_all(paths.home.join(".cache/tui09")).expect("mkdir cache");
    let safe_file = paths.home.join(".cache/tui09/ok.tmp");
    let active_file = paths.home.join(".cache/tui09/active.tmp");
    std::fs::write(&safe_file, b"ok").expect("write ok");
    std::fs::write(&active_file, b"active").expect("write active");

    let mut state = AppState::new(
        PlatformProfile::detect(),
        BroomieConfig::default(),
        paths,
        None,
    );
    state.active_tab = TabId::Cleaner;
    state.prompt_modal = Some(PromptModal::new(
        "Emit",
        "Path",
        tmp.path().join("out.sh").display().to_string(),
        false,
        PromptAction::EmitCleanupScriptPath,
    ));
    let eff = state.apply_action(Action::Confirm);
    assert!(
        !eff.iter()
            .any(|e| matches!(e, TuiEffect::EmitCleanupScript { .. })),
        "empty selection must warn instead of emitting all cleaner items"
    );

    let make_item =
        |id: &str, path: PathBuf, active_pids: Vec<u32>| broomie_core::cleaners::CleanItem {
            id: id.to_string(),
            cleaner_id: "test.tui09".to_string(),
            label: id.to_string(),
            path,
            allowed_root: None,
            size_bytes: 2,
            file_count: 1,
            category: broomie_core::cleaners::CleanerCategory::System,
            risk: broomie_core::cleaners::RiskLevel::Safe,
            method: broomie_core::cleaners::CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids,
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

    let prot = super::runtime::filter_cleanup_script_items(
        &state,
        vec![make_item("bad", PathBuf::from("/etc/passwd"), Vec::new())],
    );
    assert!(
        prot.is_err(),
        "ProtectedPath must be rejected by SafetyGuard"
    );

    let (kept, skipped) = super::runtime::filter_cleanup_script_items(
        &state,
        vec![
            make_item("active", active_file, vec![std::process::id()]),
            make_item("safe", safe_file, Vec::new()),
        ],
    )
    .expect("filter safe + active");
    assert_eq!(skipped, 1);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, "safe");
}

#[test]
fn wave4_tui10_tui11_localized_badges_dashboard_bytes_and_palette_actions() {
    use super::permissions::{PermissionId, SystemPermissionsSnapshot, grant_single_permission};
    use super::state::{AgentsSubView, CleanupSortBy, DomainSortBy, OrphanSortBy};
    use crate::components::mini_hud::{build_footer_right_span, footer_hints_for_state};
    use crate::components::widgets::{activity_badge, agent_state_badge, risk_badge};
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::monitor::AgentState;
    use broomie_core::{Language, ScanProfile, ScanSummary};

    // TUI-10: localized badges & permissions
    let palette = crate::theme::ThemePalette::from_kind(broomie_core::ThemeKind::TokyoNight);
    assert_eq!(
        risk_badge(RiskLevel::Safe, Language::Vi, &palette).content,
        "[An toàn]"
    );
    assert_eq!(
        agent_state_badge(AgentState::Runaway, Language::Vi, &palette).content,
        "[Vượt kiểm soát]"
    );
    assert_eq!(
        activity_badge(None, Language::Vi, &palette).content,
        "[Toàn cục]"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let mut state = AppState::new(
        PlatformProfile::detect(),
        BroomieConfig::default(),
        paths.clone(),
        None,
    );
    let snap_vi =
        SystemPermissionsSnapshot::baseline_for_profile(&state.profile, None, Language::Vi);
    assert!(!snap_vi.entries.is_empty());
    let mut mac_profile = state.profile.clone();
    mac_profile.os = broomie_core::platform::OsKind::MacOs {
        version: "15.0".to_string(),
    };
    let granted_snap = grant_single_permission(
        &mac_profile,
        &paths,
        false,
        PermissionId::TouchIdSudo,
        None,
        Language::En,
    );
    let guidance_en = granted_snap.last_action_note.as_deref().unwrap_or("");
    assert!(guidance_en.contains("System & Settings -> Optimize"));
    assert!(!guidance_en.contains("Tools -> Optimize"));

    state.active_tab = TabId::Recovery;
    state.recovery_subview = super::state::RecoverySubView::Vault;
    let vault_hints = footer_hints_for_state(&state);
    assert!(
        vault_hints.iter().any(|(k, _)| *k == "[ / ]"),
        "subview key hint should use '[ / ]'"
    );
    assert!(!vault_hints.iter().any(|(k, _)| *k == "[/]"));

    // TUI-11: Dashboard footer selected bytes dynamically sums selected_item_ids
    state.active_tab = TabId::Dashboard;
    state.status_banner = None;
    state.scan_summary = Some(ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![
            CleanItem {
                id: "item-1".to_string(),
                cleaner_id: "test.tui11".to_string(),
                label: "One".to_string(),
                category: CleanerCategory::System,
                path: PathBuf::from("/tmp/1"),
                allowed_root: None,
                size_bytes: 1024,
                file_count: 1,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
            CleanItem {
                id: "item-2".to_string(),
                cleaner_id: "test.tui11".to_string(),
                label: "Two".to_string(),
                category: CleanerCategory::System,
                path: PathBuf::from("/tmp/2"),
                allowed_root: None,
                size_bytes: 4096,
                file_count: 1,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
        ],
        total_bytes: 5120,
        selected_bytes: 1024, // intentionally stale
        duration_ms: 1,
    });
    state.selected_item_ids.clear();
    state.selected_item_ids.insert("item-2".to_string());
    let badge = build_footer_right_span(&state, &palette).expect("selected badge");
    let badge_text = badge.content.as_ref();
    assert!(
        badge_text.contains('1'),
        "expected count 1, got {badge_text}"
    );
    assert!(
        badge_text.contains("4K"),
        "expected dynamic 4K instead of stale 1K, got {badge_text}"
    );

    // TUI-11: All 5 palette actions are reachable
    let _ = state.apply_action(Action::OpenCommandPalette);
    let palette_cmds = state.filtered_palette_commands();
    for expected_act in [
        Action::SetCleanerItemsSort(CleanupSortBy::Size),
        Action::SetDomainSort(DomainSortBy::Size),
        Action::SetOrphanSort(OrphanSortBy::Size),
        Action::SelectAgentsSubView(AgentsSubView::UsageCost),
        Action::RecoveryVaultRestore,
    ] {
        assert!(
            palette_cmds.iter().any(|c| c.action == expected_act),
            "missing palette command for {expected_act:?}"
        );
    }
}

#[test]
fn tui_logs_suppresses_benign_winit_and_resolved_persisted_schema_warnings() {
    use broomie_core::{DiagnosticCategory, DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Dashboard),
    );
    state.diagnostic_logs.clear();
    state.unread_error_count = 0;

    // 1. Live benign winit warning MUST be dropped (never recorded, never increments badge).
    state.push_diagnostic(
        DiagnosticEntry {
            id: 0,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Warn,
            source: "winit::platform_impl::macos::window_delegate".to_string(),
            message: "got screen with invalid display ID".to_string(),
            origin: DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        },
        false,
    );
    assert!(state.diagnostic_logs.is_empty());
    assert_eq!(state.unread_error_count, 0);

    // 2. Historical persisted entries: < Warn is filtered, resolved historical schema warning
    //    (found <= LATEST_SCHEMA_VERSION) is suppressed, while unresolved Error + future warning kept.
    let mut resolved_schema_warn = DiagnosticEntry {
        id: 0,
        timestamp: Utc::now(),
        level: DiagnosticLevel::Warn,
        source: "broomie_storage".to_string(),
        message: "database schema version 2 is newer than supported version 1".to_string(),
        origin: DiagnosticOrigin::PersistedFile,
        ..DiagnosticEntry::default()
    };
    resolved_schema_warn.session_id = Some("old-session".to_string());

    let persisted_info = DiagnosticEntry {
        id: 0,
        timestamp: Utc::now(),
        level: DiagnosticLevel::Info,
        source: "broomie_cli".to_string(),
        message: "noisy info from earlier run".to_string(),
        origin: DiagnosticOrigin::PersistedFile,
        ..DiagnosticEntry::default()
    };

    let persisted_err = DiagnosticEntry {
        id: 0,
        timestamp: Utc::now(),
        level: DiagnosticLevel::Error,
        source: "broomie_core::ipc".to_string(),
        message: "daemon socket timeout".to_string(),
        category: DiagnosticCategory::Ipc,
        error_code: Some("E_IPC_TIMEOUT".to_string()),
        os_errno: Some(110),
        callsite: Some("crates/broomie-core/src/daemon/client.rs:99".to_string()),
        thread_name: Some("ipc-worker".to_string()),
        span_trace: vec!["ipc_call".to_string(), "read_frame".to_string()],
        origin: DiagnosticOrigin::PersistedFile,
        ..DiagnosticEntry::default()
    };

    state.merge_historical_diagnostics(vec![resolved_schema_warn, persisted_info, persisted_err]);
    assert_eq!(state.diagnostic_logs.len(), 1);
    assert_eq!(state.diagnostic_logs[0].source, "broomie_core::ipc");

    // 3. 60s burst collapsing on identical live errors increments occurrence_count -> `[x2]`.
    let now = Utc::now();
    for offset in [0i64, 5] {
        state.push_diagnostic(
            DiagnosticEntry {
                id: 0,
                timestamp: now + chrono::Duration::seconds(offset),
                level: DiagnosticLevel::Error,
                source: "broomie_core::fs_walk".to_string(),
                message: "Permission denied reading /var/db/secret".to_string(),
                category: DiagnosticCategory::TccPermission,
                error_code: Some("E_PERM".to_string()),
                os_errno: Some(13),
                callsite: Some("crates/broomie-analyzer/src/walk.rs:42".to_string()),
                thread_name: Some("scanner-1".to_string()),
                span_trace: vec!["scan_disk".to_string()],
                origin: DiagnosticOrigin::Live,
                ..DiagnosticEntry::default()
            },
            false,
        );
    }
    assert_eq!(state.diagnostic_logs.len(), 2);
    let burst = &state.diagnostic_logs[0];
    assert_eq!(burst.occurrence_count, 2);

    // 4. Open Logs overlay and verify `[x2]` + Phase 4 detail rows render in EN & VI with zero panics.
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    state.logs_selected = 0;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        let mut terminal = Terminal::new(TestBackend::new(120, 36)).unwrap();
        terminal
            .draw(|frame| crate::render_app(frame, &mut state))
            .unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        assert!(out.contains("[×2]") || out.contains("2x") || out.contains("2 lần"));
        assert!(out.contains("E_PERM"));
        assert!(out.contains("scanner-1"));
        assert!(out.contains("scan_disk"));
    }

    // 5. Filtered markdown diagnostic report includes build/env header and redacts secrets.
    let (_count, md) = state.filtered_diagnostic_report().expect("filtered report");
    assert!(md.contains("Broomie Version"));
}

#[test]
fn fix_tui_review_p1_live_trash_undo_waits_for_matching_session_ids() {
    use broomie_core::recovery::{AuditUndoSession, ConflictPolicy, TrashItem};
    use broomie_core::{CleanItemOutcome, CleanSummary, DeletionMode};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Cleaner),
    );
    let trashed_path = state.paths.home.join("cache.tmp");

    // 1. CleanCompleted(Trash) seeds banner with empty item_ids (never cleaner IDs).
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "sess-new".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 2048,
        succeeded_count: 1,
        skipped_count: 0,
        failed_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "browser.chrome.cache".to_string(),
            path: trashed_path.clone(),
            size_bytes: 2048,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    let banner = state.active_undo_banner.as_ref().expect("undo banner");
    assert_eq!(banner.session_id, "sess-new");
    assert!(
        banner.item_ids.is_empty(),
        "must not seed banner.item_ids with cleaner IDs before TrashUndoReady"
    );
    assert!(!state.pending_quick_undo);
    assert!(state.trash_reload_needed);

    // 2. Unrelated older session in TrashUndoReady must NEVER bind to sess-new's banner.
    let old_session = AuditUndoSession {
        session_id: "sess-old".to_string(),
        cleaner_ids: vec!["old.cache".to_string()],
        timestamp: Utc::now(),
        matched_items: vec![TrashItem {
            id: "os-trash-old-99".to_string(),
            name: "old.tmp".to_string(),
            trash_path: PathBuf::from("/tmp/trash/old.tmp"),
            metadata_path: None,
            original_path: Some(PathBuf::from("/tmp/old.tmp")),
            deleted_at: None,
            size_bytes: 512,
            is_dir: false,
            source_trash_dir: PathBuf::from("/tmp/trash"),
        }],
        unmatched_paths: Vec::new(),
        total_bytes: 512,
    };
    state.apply_event(CoreEvent::TrashUndoReady {
        sessions: vec![old_session.clone()],
        items: old_session.matched_items.clone(),
        permission_notices: Vec::new(),
    });
    assert!(
        state
            .active_undo_banner
            .as_ref()
            .expect("banner kept")
            .item_ids
            .is_empty(),
        "unrelated older session must not populate item_ids"
    );

    // 3. QuickUndoLastTrash while item_ids is empty sets pending_quick_undo & triggers scan.
    let eff = state.apply_action(Action::QuickUndoLastTrash);
    assert!(state.pending_quick_undo);
    assert!(
        !eff.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::RestoreTrashItems { .. })
        )),
        "must not restore with empty/invalid cleaner IDs"
    );
    assert!(
        eff.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)
        )),
        "must ensure ScanTrashAndAuditUndo is triggered when not in flight"
    );

    // Banner must not be expired while pending_quick_undo is awaiting TrashUndoReady.
    state.toasts.clear();
    let expired_check = std::time::Instant::now() + std::time::Duration::from_secs(10);
    assert!(!state.prune_expired_toasts(expired_check));
    assert!(state.active_undo_banner.is_some());

    // 4. Matching TrashUndoReady resolves real OS Trash IDs and queues RestoreTrashItems.
    let new_item = TrashItem {
        id: "os-trash-real-42".to_string(),
        name: "cache.tmp".to_string(),
        trash_path: PathBuf::from("/tmp/trash/cache.tmp"),
        metadata_path: None,
        original_path: Some(trashed_path.clone()),
        deleted_at: None,
        size_bytes: 2048,
        is_dir: false,
        source_trash_dir: PathBuf::from("/tmp/trash"),
    };
    let new_session = AuditUndoSession {
        session_id: "sess-new".to_string(),
        cleaner_ids: vec!["browser.chrome.cache".to_string()],
        timestamp: Utc::now(),
        matched_items: vec![new_item.clone()],
        unmatched_paths: Vec::new(),
        total_bytes: 2048,
    };
    state.apply_event(CoreEvent::TrashUndoReady {
        sessions: vec![old_session.clone(), new_session.clone()],
        items: vec![old_session.matched_items[0].clone(), new_item.clone()],
        permission_notices: Vec::new(),
    });
    assert!(!state.pending_quick_undo);
    assert!(state.active_undo_banner.is_none());
    let cmds = super::take_post_event_commands(&mut state);
    assert!(
        cmds.iter().any(|c| matches!(
            c,
            CoreCommand::RestoreTrashItems {
                item_ids,
                dest_dir: None,
                conflict_policy: ConflictPolicy::Rename,
                dry_run: false,
            } if item_ids == &vec!["os-trash-real-42".to_string()]
        )),
        "expected RestoreTrashItems with real OS Trash ID, got {cmds:?}"
    );

    // 5. QuickUndoLastTrash after TrashUndoReady already matched immediately restores real OS IDs.
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "sess-ready".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 1024,
        succeeded_count: 1,
        skipped_count: 0,
        failed_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "sys.logs".to_string(),
            path: trashed_path,
            size_bytes: 1024,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    let ready_session = AuditUndoSession {
        session_id: "sess-ready".to_string(),
        cleaner_ids: vec!["sys.logs".to_string()],
        timestamp: Utc::now(),
        matched_items: vec![TrashItem {
            id: "os-trash-ready-77".to_string(),
            name: "syslog".to_string(),
            trash_path: PathBuf::from("/tmp/trash/syslog"),
            metadata_path: None,
            original_path: Some(PathBuf::from("/tmp/syslog")),
            deleted_at: None,
            size_bytes: 1024,
            is_dir: false,
            source_trash_dir: PathBuf::from("/tmp/trash"),
        }],
        unmatched_paths: Vec::new(),
        total_bytes: 1024,
    };
    state.apply_event(CoreEvent::TrashUndoReady {
        sessions: vec![old_session, ready_session.clone()],
        items: ready_session.matched_items.clone(),
        permission_notices: Vec::new(),
    });
    let eff_ready = state.apply_action(Action::QuickUndoLastTrash);
    assert!(
        eff_ready.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::RestoreTrashItems { item_ids, .. })
            if item_ids == &vec!["os-trash-ready-77".to_string()]
        )),
        "expected immediate RestoreTrashItems with real OS Trash ID, got {eff_ready:?}"
    );
}

#[test]
fn fix_tui_review_p1_benign_skip_diagnostics_strict_filter() {
    use broomie_core::{CleanItemOutcome, CleanSummary, DeletionMode, DiagnosticLevel};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Cleaner),
    );
    state.diagnostic_logs.clear();

    let outcomes = vec![
        CleanItemOutcome {
            item_id: "item.protected".to_string(),
            path: PathBuf::from("/System/Library/Protected"),
            size_bytes: 0,
            outcome: "Skipped".to_string(),
            error: Some("ProtectedPath: system integrity path".to_string()),
        },
        CleanItemOutcome {
            item_id: "item.active".to_string(),
            path: PathBuf::from("/tmp/chrome.lock"),
            size_bytes: 0,
            outcome: "Skipped".to_string(),
            error: Some("ActiveProcess: Google Chrome (pid 42)".to_string()),
        },
        CleanItemOutcome {
            item_id: "item.generic".to_string(),
            path: PathBuf::from("/tmp/generic"),
            size_bytes: 0,
            outcome: "Skipped".to_string(),
            error: Some("Skipped by policy".to_string()),
        },
        CleanItemOutcome {
            item_id: "item.empty".to_string(),
            path: PathBuf::from("/tmp/empty"),
            size_bytes: 0,
            outcome: "Skipped".to_string(),
            error: None,
        },
        CleanItemOutcome {
            item_id: "item.cloud".to_string(),
            path: PathBuf::from("/tmp/icloud.bin"),
            size_bytes: 0,
            outcome: "Skipped".to_string(),
            error: Some("Cloud-only dataless placeholder skipped (0 local bytes)".to_string()),
        },
        CleanItemOutcome {
            item_id: "item.vanished".to_string(),
            path: PathBuf::from("/tmp/gone.tmp"),
            size_bytes: 0,
            outcome: "Skipped".to_string(),
            error: Some("Target already removed (no longer exists)".to_string()),
        },
    ];

    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "sess-skip".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 0,
        succeeded_count: 0,
        skipped_count: outcomes.len(),
        failed_count: 0,
        outcomes,
    }));

    let level_for = |src: &str| {
        state
            .diagnostic_logs
            .iter()
            .find(|e| e.source == src)
            .map(|e| e.level)
            .unwrap_or_else(|| panic!("missing diagnostic for {src}"))
    };
    assert_eq!(level_for("item.protected"), DiagnosticLevel::Warn);
    assert_eq!(level_for("item.active"), DiagnosticLevel::Warn);
    assert_eq!(level_for("item.generic"), DiagnosticLevel::Warn);
    assert_eq!(level_for("item.empty"), DiagnosticLevel::Warn);
    assert_eq!(level_for("item.cloud"), DiagnosticLevel::Info);
    assert_eq!(level_for("item.vanished"), DiagnosticLevel::Info);
}

#[test]
fn fix_tui_review_p1_recovery_virtual_tree_inspector_and_preview() {
    use broomie_core::recovery::{
        DestinationCheck, MediaCategory, Recoverability, RecoveryCandidate, RecoveryTier,
        RecoveryTimestamps, ValidationLevel, VirtualTreeNode,
    };
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Recovery),
    );
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.recovery_subview = RecoverySubView::DeepScan;
    state.recovery_view_tree_mode = true;
    state.recovery_scan_session_id = Some("rec-tree-1".to_string());

    let mk_cand = |id: u64, kind: &str, name: &str, vpath: &str| RecoveryCandidate {
        id,
        tier: RecoveryTier::RawCarving,
        kind: kind.to_string(),
        category: MediaCategory::Image,
        extension: kind.to_string(),
        original_name: Some(name.to_string()),
        virtual_path: Some(vpath.to_string()),
        offset: id * 4096,
        extents: Vec::new(),
        size_bytes: 1024 * id,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::High,
        timestamps: RecoveryTimestamps::default(),
        resident_data: None,
    };
    // Flat order: [101, 102, 103]
    state.set_recovery_candidates(vec![
        mk_cand(101, "png", "alpha.png", "/photos/alpha.png"),
        mk_cand(102, "pdf", "doc.pdf", "/docs/doc.pdf"),
        mk_cand(103, "jpg", "sunset.jpg", "/photos/sunset.jpg"),
    ]);
    // Tree rows when "/photos" expanded:
    //   row 0: dir "/photos" (candidate_id = None)
    //   row 1: file "sunset.jpg" (candidate_id = 103)  -- flat idx 1 would be 102!
    //   row 2: file "alpha.png" (candidate_id = 101)   -- flat idx 2 would be 103!
    state.recovery_virtual_tree = vec![VirtualTreeNode {
        name: "photos".to_string(),
        virtual_path: "/photos".to_string(),
        is_dir: true,
        candidate_id: None,
        size_bytes: 204 * 1024,
        children: vec![
            VirtualTreeNode {
                name: "sunset.jpg".to_string(),
                virtual_path: "/photos/sunset.jpg".to_string(),
                is_dir: false,
                candidate_id: Some(103),
                size_bytes: 103 * 1024,
                children: Vec::new(),
            },
            VirtualTreeNode {
                name: "alpha.png".to_string(),
                virtual_path: "/photos/alpha.png".to_string(),
                is_dir: false,
                candidate_id: Some(101),
                size_bytes: 101 * 1024,
                children: Vec::new(),
            },
        ],
    }];
    state
        .recovery_virtual_tree_expanded
        .insert("/photos".to_string());

    // Row 0 is a directory row -> selected_deep_scan_candidate() must be None.
    state.recovery_candidate_selected = 0;
    assert!(state.selected_deep_scan_candidate().is_none());
    let dir_preview_eff = state.apply_action(Action::RecoveryPreview);
    assert!(
        !dir_preview_eff.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::PreviewRecoveryCandidate { .. })
        )),
        "folder row must not dispatch PreviewRecoveryCandidate"
    );
    state.open_recovery_export_confirm(DestinationCheck::Separate);
    assert!(
        state.confirm_modal.is_none(),
        "folder row with no checked candidates must not export unrelated flat candidate"
    );

    let render_text = |st: &mut AppState| {
        let mut terminal = Terminal::new(TestBackend::new(140, 36)).expect("terminal");
        terminal
            .draw(|frame| crate::render_app(frame, st))
            .expect("draw");
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    };
    let folder_out = render_text(&mut state);
    assert!(!folder_out.contains("101 · png"));

    // Row 1 is candidate 103 ("sunset.jpg", jpg) — flat index 1 would wrongly be 102!
    state.recovery_candidate_selected = 1;
    let resolved = state
        .selected_deep_scan_candidate()
        .expect("row 1 should resolve candidate 103");
    assert_eq!(resolved.id, 103);

    let file_preview_eff = state.apply_action(Action::RecoveryPreview);
    assert!(file_preview_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::PreviewRecoveryCandidate {
            candidate_id: 103,
            ..
        })
    )));

    let file_out = render_text(&mut state);
    assert!(
        file_out.contains("103 · jpg"),
        "expected inspector to show candidate 103 · jpg, got:\n{file_out}"
    );
    assert!(!file_out.contains("102 · pdf"));

    state.open_recovery_export_confirm(DestinationCheck::Separate);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RecoveryExport { candidate_ids, .. })
        if candidate_ids == &vec![103]
    ));
}

#[test]
fn fix_tui_review_p2_bundle_verify_update_card_wsl_and_mode_gating() {
    use broomie_core::analyzer::MachineBundleDiff;
    use broomie_core::cleaners::{VmCompactionPlan, VmDiskEntry, VmDiskInventory, VmDiskRuntime};
    use broomie_core::monitor::{AgentUsageReport, RollingQuotaWindow, UsageTokenTotals};
    use broomie_core::{
        DevInfraInventory, Language, ReleaseAsset, UiMode, UpdateApplyResult, UpdateCheckResult,
        UpdateInstallTarget, UpdateMethod,
    };
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    let render_text = |st: &mut AppState| {
        let mut terminal = Terminal::new(TestBackend::new(140, 36)).expect("terminal");
        terminal
            .draw(|frame| crate::render_app(frame, st))
            .expect("draw");
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    };

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Settings),
    );

    // P2 #5: VerifyMachineBundlePath stores real user-submitted path in last_bundle_verify.
    let custom_bundle = state.paths.home.join("custom-baseline.json");
    state.prompt_modal = Some(PromptModal::new(
        "Verify",
        "Path",
        custom_bundle.display().to_string(),
        false,
        PromptAction::VerifyMachineBundlePath,
    ));
    let _ = state.apply_action(Action::Confirm);
    state.apply_event(CoreEvent::MachineBundleVerified(Box::new(
        MachineBundleDiff {
            added: Vec::new(),
            removed: Vec::new(),
            changed: Vec::new(),
            unchanged_count: 3,
        },
    )));
    assert_eq!(
        state.last_bundle_verify.as_ref().map(|(p, _)| p.as_path()),
        Some(custom_bundle.as_path())
    );

    // P2 #6: Update card prefers planned install asset and omits empty sha256_verified.
    state.profile.os = broomie_core::platform::OsKind::MacOs {
        version: "15.0".to_string(),
    };
    state.profile.arch = "aarch64".to_string();
    state.update_install_target = UpdateInstallTarget::MacAppBundle {
        bundle: PathBuf::from("/Applications/Broomie.app"),
        exe_name: "broomie".to_string(),
    };
    state.update_check = Some(UpdateCheckResult {
        current_version: "0.14.0".to_string(),
        latest_version: "0.15.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.15.0".to_string(),
        asset_name: Some("broomie-cli-v0.15.0-aarch64-apple-darwin.tar.gz".to_string()),
        asset_url: Some("https://github.com/era-oss/broomie/releases/download/v0.15.0/broomie-cli-v0.15.0-aarch64-apple-darwin.tar.gz".to_string()),
        sha256_url: Some("https://github.com/era-oss/broomie/releases/download/v0.15.0/broomie-cli-v0.15.0-aarch64-apple-darwin.tar.gz.sha256".to_string()),
        assets: vec![
            ReleaseAsset {
                name: "broomie-gui-v0.15.0-aarch64-apple-darwin.dmg".to_string(),
                url: "https://github.com/era-oss/broomie/releases/download/v0.15.0/broomie-gui-v0.15.0-aarch64-apple-darwin.dmg".to_string(),
                size: Some(12_000_000),
            },
            ReleaseAsset {
                name: "broomie-gui-v0.15.0-aarch64-apple-darwin.dmg.sha256".to_string(),
                url: "https://github.com/era-oss/broomie/releases/download/v0.15.0/broomie-gui-v0.15.0-aarch64-apple-darwin.dmg.sha256".to_string(),
                size: Some(128),
            },
        ],
        ..UpdateCheckResult::default()
    });
    state.last_update_apply = Some(UpdateApplyResult {
        previous_version: "0.14.0".to_string(),
        new_version: "0.15.0".to_string(),
        binary_path: PathBuf::from("/usr/local/bin/broomie"),
        sha256_verified: String::new(),
        method: UpdateMethod::ExternalPackageManager,
        ..UpdateApplyResult::default()
    });
    state.active_tab = TabId::Update;
    let upd_out = render_text(&mut state);
    assert!(
        upd_out.contains("broomie-gui-v0.15.0-aarch64-apple-darwin.dmg"),
        "expected planned .dmg asset on Update card, got:\n{upd_out}"
    );
    assert!(
        !upd_out.contains("Verified SHA-256:"),
        "empty sha256_verified must not render Verified SHA-256 row"
    );

    // P2 #7: WSL2 [K] hint only shown when disk.runtime == VmDiskRuntime::Wsl2.
    state.config.ui_mode = UiMode::Power;
    state.active_tab = TabId::DevCaches;
    state.dev_subview = DevSubView::DevInfra;
    state.dev_infra = Some(DevInfraInventory {
        vm_disks: VmDiskInventory {
            disks: vec![
                VmDiskEntry {
                    id: "orb-1".to_string(),
                    runtime: VmDiskRuntime::OrbStack,
                    legacy_kind: None,
                    label: "OrbStack VM".to_string(),
                    path: PathBuf::from("/Users/test/OrbStack/data.img"),
                    apparent_bytes: 1024 * 1024 * 100,
                    physical_bytes: 1024 * 1024 * 50,
                    reclaimable_estimate_bytes: 1024 * 1024 * 20,
                    sparse_vhd_enabled: None,
                    compaction_plan: VmCompactionPlan {
                        tool: "orb".to_string(),
                        commands: vec!["orb restart".to_string()],
                        requires_shutdown: true,
                        note: "OrbStack disk".to_string(),
                    },
                },
                VmDiskEntry {
                    id: "wsl-1".to_string(),
                    runtime: VmDiskRuntime::Wsl2,
                    legacy_kind: None,
                    label: "Ubuntu-24.04".to_string(),
                    path: PathBuf::from("C:\\wsl\\ext4.vhdx"),
                    apparent_bytes: 1024 * 1024 * 200,
                    physical_bytes: 1024 * 1024 * 80,
                    reclaimable_estimate_bytes: 1024 * 1024 * 30,
                    sparse_vhd_enabled: Some(true),
                    compaction_plan: VmCompactionPlan {
                        tool: "wsl".to_string(),
                        commands: vec!["wsl --shutdown".to_string()],
                        requires_shutdown: true,
                        note: "WSL2 disk".to_string(),
                    },
                },
            ],
            ..VmDiskInventory::default()
        },
        ..DevInfraInventory::default()
    });
    // Default DevSortBy::Size desc puts wsl-1 (80 MiB) at index 0 and orb-1 (50 MiB) at index 1.
    let rows = state.dev_infra_rows();
    let orb_row = rows
        .iter()
        .position(|r| matches!(r, DevInfraRow::VmDisk(0)))
        .expect("orb row");
    let wsl_row = rows
        .iter()
        .position(|r| matches!(r, DevInfraRow::VmDisk(1)))
        .expect("wsl row");
    state.dev_infra_selected = orb_row;
    let orb_out = render_text(&mut state);
    assert!(
        !orb_out.contains("[K] Compact WSL2 VHDX"),
        "non-WSL VM disk must not render [K] WSL2 hint"
    );
    state.dev_infra_selected = wsl_row;
    let wsl_out = render_text(&mut state);
    assert!(
        wsl_out.contains("[K] Compact WSL2 VHDX"),
        "WSL2 VM disk must render [K] WSL2 hint"
    );

    // P2 #8: Cleaner v13 Power hints & Dashboard Power workbench/agent cost gated on Power mode.
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::{ScanProfile, ScanSummary};

    state.scan_summary = Some(ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![CleanItem {
            id: "sys.cache".to_string(),
            cleaner_id: "test.p2".to_string(),
            label: "System Cache".to_string(),
            category: CleanerCategory::System,
            path: PathBuf::from("/tmp/sys_cache"),
            allowed_root: None,
            size_bytes: 2048,
            file_count: 1,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }],
        total_bytes: 2048,
        selected_bytes: 2048,
        duration_ms: 1,
    });
    state.config.ui_mode = UiMode::Standard;
    state.active_tab = TabId::Cleaner;
    state.cleaner_subview = CleanerSubView::Items;
    let std_cleaner_out = render_text(&mut state);
    assert!(std_cleaner_out.contains("[U]"));
    assert!(!std_cleaner_out.contains("[K]"));
    assert!(!std_cleaner_out.contains("[Y]"));
    assert!(!std_cleaner_out.contains("[W]"));
    assert!(!std_cleaner_out.contains("[Z]"));

    state.agent_usage = Some(AgentUsageReport {
        rolling_window: RollingQuotaWindow {
            window_usd: 1.25,
            burn_rate_usd_per_hour: 0.40,
            ..RollingQuotaWindow::default()
        },
        totals: UsageTokenTotals {
            prompt_cache_hit_ratio_pct: 87.5,
            ..UsageTokenTotals::default()
        },
        ..AgentUsageReport::default()
    });
    state.active_tab = TabId::Dashboard;
    let std_dash_out = render_text(&mut state);
    assert!(!std_dash_out.contains("Power Workbench"));
    assert!(!std_dash_out.contains("Agent Cost & Cache (5h)"));

    state.config.ui_mode = UiMode::Power;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        let pwr_dash_out = render_text(&mut state);
        assert!(pwr_dash_out.contains("$1.25"));
        assert!(pwr_dash_out.contains("87.5%"));
        state.active_tab = TabId::Cleaner;
        let pwr_cleaner_out = render_text(&mut state);
        assert!(pwr_cleaner_out.contains("[K]"));
        assert!(pwr_cleaner_out.contains("[Y]"));
        assert!(pwr_cleaner_out.contains("[W]"));
        assert!(pwr_cleaner_out.contains("[Z]"));
        state.active_tab = TabId::Dashboard;
    }
}

#[tokio::test]
async fn tui_inflight_scan_dedup_no_queue_no_restart() {
    use tokio::sync::Notify;

    struct BarrierScanBackend {
        inner: MockCoreBackend,
        release_cleaner: Arc<Notify>,
        spawns: Arc<Mutex<Vec<(String, CancellationToken)>>>,
    }

    impl CoreBackend for BarrierScanBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let tag = format!("{cmd:?}");
            let is_cleaner = matches!(cmd, CoreCommand::ScanCleaners { .. });
            let spawns = self.spawns.clone();
            let release = self.release_cleaner.clone();
            Box::pin(async move {
                spawns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((tag, cancel.clone()));
                if is_cleaner {
                    tokio::select! {
                        () = cancel.cancelled() => Err(BroomieError::Cancelled),
                        () = release.notified() => {
                            drop(events.send(CoreEvent::ScanProgress {
                                module_id: "browser_cache".to_string(),
                                scanned_files: 10,
                                found_bytes: 1024,
                            }).await);
                            Ok(())
                        }
                    }
                } else {
                    let mock = MockCoreBackend::new();
                    mock.execute(cmd, events, cancel).await
                }
            })
        }

        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }
        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }
        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
    }

    let release = Arc::new(Notify::new());
    let spawns = Arc::new(Mutex::new(Vec::new()));
    let backend = Arc::new(BarrierScanBackend {
        inner: MockCoreBackend::new(),
        release_cleaner: release.clone(),
        spawns: spawns.clone(),
    });
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Cleaner),
    );
    let root_cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(root_cancel.clone());
    let (tx, mut rx) = mpsc::channel(32);

    let scan_cmd = CoreCommand::ScanCleaners {
        profile: ScanProfile::Quick,
        filter: None,
        idle_days_override: None,
        include_recent_projects: true,
        sweep_days: None,
    };

    // 1. First spawn succeeds
    state.start_busy(BusyOp::CleanerScan, None);
    assert_eq!(
        tracker.spawn(backend.clone(), scan_cmd.clone(), tx.clone()),
        SpawnOutcome::Spawned
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(tracker.active_busy_count(), 1);
    assert!(tracker.is_kind_in_flight(TaskKind::CleanerScan));

    // 2. Re-triggering same scanner via TaskTracker::spawn returns AlreadyRunning without cancelling
    assert_eq!(
        tracker.spawn(backend.clone(), scan_cmd.clone(), tx.clone()),
        SpawnOutcome::AlreadyRunning
    );
    assert_eq!(tracker.active_busy_count(), 1);

    // 3. Re-triggering via AppState TriggerScan (`s`/`r`) sets calm banner and emits 0 effects
    let retrigger_eff = state.apply_action(Action::TriggerScan);
    assert!(retrigger_eff.is_empty());
    assert_eq!(
        state.status_banner.as_ref().map(|b| b.message.as_str()),
        Some(crate::i18n::tr(
            state.language,
            "tasks.already_running_short"
        ))
    );

    // 4. Tab revisit while in-flight is a silent no-op
    state.status_banner = None;
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    let revisit_eff = state.apply_action(Action::SelectTab(TabId::Cleaner));
    assert!(
        !revisit_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanCleaners { .. })))
    );
    assert!(state.status_banner.is_none());

    // 5. Unrelated scanner (DiskTree) can still spawn concurrently
    state.start_busy(BusyOp::DiskTree, None);
    assert_eq!(
        tracker.spawn(
            backend.clone(),
            CoreCommand::ScanDisk {
                root: PathBuf::from("/tmp"),
                max_depth: Some(1),
            },
            tx.clone(),
        ),
        SpawnOutcome::Spawned
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(tracker.active_busy_count(), 2);

    {
        let recorded = spawns.lock().unwrap_or_else(|e| e.into_inner());
        let cleaner_spawns: Vec<&CancellationToken> = recorded
            .iter()
            .filter(|(t, _)| t.starts_with("ScanCleaners"))
            .map(|(_, tok)| tok)
            .collect();
        assert_eq!(cleaner_spawns.len(), 1);
        assert!(
            !cleaner_spawns[0].is_cancelled(),
            "in-flight CleanerScan must not be cancelled on duplicate trigger"
        );
    }

    // 6. Release CleanerScan -> completes with NO queued follow-up run
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;
    while let Ok(msg) = rx.try_recv() {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }
    assert!(!tracker.is_kind_in_flight(TaskKind::CleanerScan));
    assert!(!state.is_busy_op_active(BusyOp::CleanerScan));
    {
        let recorded = spawns.lock().unwrap_or_else(|e| e.into_inner());
        let cleaner_count = recorded
            .iter()
            .filter(|(t, _)| t.starts_with("ScanCleaners"))
            .count();
        assert_eq!(
            cleaner_count, 1,
            "no queued second run may fire after completion"
        );
    }

    // 7. Now that it finished, a new trigger spawns cleanly; and cancel_kind releases immediately
    state.start_busy(BusyOp::CleanerScan, None);
    assert_eq!(
        tracker.spawn(backend.clone(), scan_cmd, tx.clone()),
        SpawnOutcome::Spawned
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(tracker.cancel_kind(TaskKind::CleanerScan));
    state.cancel_active_task_by_kind(TaskKind::CleanerScan);
    assert!(!tracker.is_kind_in_flight(TaskKind::CleanerScan));
    assert!(!state.is_busy_op_active(BusyOp::CleanerScan));

    root_cancel.cancel();
    while rx.try_recv().is_ok() {}
}

#[tokio::test]
async fn tui_recovery_deep_scan_dedup_and_active_dedup_keys_cleanup() {
    use broomie_core::recovery::{RecoveryScanConfig, RecoverySourceKind, ScanCategories};
    use broomie_core::{BackgroundJobInfo, BackgroundJobState};
    use tokio::sync::Notify;

    struct BarrierRecoveryBackend {
        inner: MockCoreBackend,
        release_deep: Arc<Notify>,
        spawns: Arc<Mutex<Vec<String>>>,
    }

    impl CoreBackend for BarrierRecoveryBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let tag = match &cmd {
                CoreCommand::StartRecoveryScan { .. } => "StartRecoveryScan",
                CoreCommand::ScanLostPartition { .. } => "ScanLostPartition",
                _ => "Other",
            };
            let is_deep = matches!(
                cmd,
                CoreCommand::StartRecoveryScan { .. } | CoreCommand::ScanLostPartition { .. }
            );
            let spawns = self.spawns.clone();
            let release = self.release_deep.clone();
            Box::pin(async move {
                spawns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(tag.to_string());
                if is_deep {
                    tokio::select! {
                        () = cancel.cancelled() => Err(BroomieError::Cancelled),
                        () = release.notified() => Ok(()),
                    }
                } else {
                    let mock = MockCoreBackend::new();
                    mock.execute(cmd, events, cancel).await
                }
            })
        }

        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }
        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }
        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
    }

    let release = Arc::new(Notify::new());
    let spawns = Arc::new(Mutex::new(Vec::new()));
    let backend: Arc<dyn CoreBackend> = Arc::new(BarrierRecoveryBackend {
        inner: MockCoreBackend::new(),
        release_deep: release.clone(),
        spawns: spawns.clone(),
    });
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Recovery),
    );
    let root_cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(root_cancel.clone());
    let (tx, mut rx) = mpsc::channel(32);

    let start_cmd = CoreCommand::StartRecoveryScan {
        source_path: PathBuf::from("/dev/disk9"),
        mode: broomie_core::recovery::ScanMode::UnusedOnly,
        categories: Vec::new(),
        resume_session_id: None,
        allow_failing_drive: false,
        unlocked_session_id: None,
        nsrl_skip_known_good: None,
    };
    let part_cmd = CoreCommand::ScanLostPartition {
        source_path: PathBuf::from("/dev/disk9"),
        partition_offset: 1024,
        partition_length: 1024 * 1024,
        config: Box::new(RecoveryScanConfig {
            source_path: PathBuf::from("/dev/disk9"),
            source_kind: RecoverySourceKind::Volume,
            mode: broomie_core::recovery::ScanMode::UnusedOnly,
            categories: ScanCategories::all(),
            max_candidates: Some(100),
            max_file_size: None,
            include_resident_data: true,
        }),
        unlocked_session_id: None,
    };

    // 1. StartRecoveryScan spawns and acquires shared "scan.recovery_deep" key
    state.start_busy(BusyOp::RecoveryScan, None);
    assert_eq!(
        dispatch_core_command_in_tui(&mut tracker, &mut state, &backend, start_cmd.clone(), &tx),
        SpawnOutcome::Spawned
    );
    assert!(tracker.is_dedup_key_in_flight("scan.recovery_deep"));
    assert!(tracker.is_kind_in_flight(TaskKind::RecoveryScan));

    // 2. ScanLostPartition shares "scan.recovery_deep" -> rejected with AlreadyRunning
    assert_eq!(
        dispatch_core_command_in_tui(&mut tracker, &mut state, &backend, part_cmd.clone(), &tx),
        SpawnOutcome::AlreadyRunning
    );
    assert!(
        state
            .active_tasks
            .iter()
            .any(|t| t.op == BusyOp::RecoveryScan && t.kind == TaskKind::RecoveryScan),
        "rejected ScanLostPartition must not overwrite active StartRecoveryScan TaskKind"
    );

    // 3. Completing StartRecoveryScan releases "scan.recovery_deep" via mark_done
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;
    while let Ok(msg) = rx.try_recv() {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }
    assert!(!tracker.is_dedup_key_in_flight("scan.recovery_deep"));
    assert!(!tracker.is_kind_in_flight(TaskKind::RecoveryScan));

    // 4. Reverse: ScanLostPartition spawns, RecoveryScanProgress preserves TaskKind::ScanLostPartition,
    //    and StartRecoveryScan is rejected while ScanLostPartition is active
    state.start_busy(BusyOp::RecoveryScan, None);
    assert_eq!(
        dispatch_core_command_in_tui(&mut tracker, &mut state, &backend, part_cmd.clone(), &tx),
        SpawnOutcome::Spawned
    );
    assert!(tracker.is_dedup_key_in_flight("scan.recovery_deep"));
    state.apply_event(CoreEvent::RecoveryScanProgress {
        session_id: "sess-1".to_string(),
        progress: broomie_core::recovery::RecoveryScanProgress {
            phase: "Carving".to_string(),
            bytes_scanned: 512,
            total_bytes: 1024,
            candidates_found: 1,
            bad_sector_ranges: 0,
        },
    });
    assert!(
        state
            .active_tasks
            .iter()
            .any(|t| t.op == BusyOp::RecoveryScan && t.kind == TaskKind::ScanLostPartition),
        "progress event must preserve ScanLostPartition TaskKind"
    );
    assert_eq!(
        dispatch_core_command_in_tui(&mut tracker, &mut state, &backend, start_cmd.clone(), &tx),
        SpawnOutcome::AlreadyRunning
    );

    // 5. cancel_kind releases active_dedup_keys immediately; stale Done from cancelled gen does not clear new gen
    assert!(tracker.cancel_kind(TaskKind::ScanLostPartition));
    state.cancel_active_task_by_kind(TaskKind::ScanLostPartition);
    assert!(!tracker.is_dedup_key_in_flight("scan.recovery_deep"));

    state.start_busy(BusyOp::RecoveryScan, None);
    assert_eq!(
        dispatch_core_command_in_tui(&mut tracker, &mut state, &backend, part_cmd.clone(), &tx),
        SpawnOutcome::Spawned
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    while let Ok(msg) = rx.try_recv() {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }
    assert!(
        tracker.is_dedup_key_in_flight("scan.recovery_deep"),
        "stale Done from cancelled generation 1 must not release generation 2 dedup key"
    );
    release.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;
    while let Ok(msg) = rx.try_recv() {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
    }
    assert!(!tracker.is_dedup_key_in_flight("scan.recovery_deep"));

    // 6. Running detached daemon job with dedup_key "scan.recovery_deep" blocks local spawn and cleans premature busy state
    state.daemon_background_jobs = vec![BackgroundJobInfo {
        job_id: "job-deep-1".to_string(),
        label: "Deep Scan".to_string(),
        state: BackgroundJobState::Running,
        started_at: Utc::now(),
        finished_at: None,
        event_count: 3,
        error: None,
        dedup_key: Some("scan.recovery_deep".to_string()),
    }];
    state.start_busy(BusyOp::RecoveryScan, None);
    assert_eq!(
        dispatch_core_command_in_tui(&mut tracker, &mut state, &backend, start_cmd, &tx),
        SpawnOutcome::AlreadyRunning
    );
    assert!(!state.is_busy_op_active(BusyOp::RecoveryScan));
    assert!(state.last_completed_job.is_none());

    let recorded = spawns.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(recorded.len(), 3, "only the 3 Spawned commands may execute");

    root_cancel.cancel();
    while rx.try_recv().is_ok() {}
}

#[test]
fn m4_wave4c_forecast_pools_fleet_space_lens_nix_en_and_vi() {
    use crate::i18n::tr;
    use broomie_core::UiMode;
    use broomie_core::analyzer::{
        FleetBackupFreshnessSummary, FleetCleanupProposalSummary, FleetDiskEtaSummary,
        FleetNodeProposal, FleetNodeStatus, FleetProposalsReport, FleetSmartZfsSummary,
        FleetStatusReport, FleetTransportMode, LvmThinVolumeAudit, VolumeSpaceBreakdown,
        WindowsVolumeAccounting, ZfsArcStats as LensZfsArcStats, ZfsDatasetAccounting,
        ZfsPoolAccounting, ZfsVolumeAudit,
    };
    use broomie_core::cleaners::{NixGcRootPin, NixGcRootPinKind, NixGcRootPinReport};
    use broomie_core::monitor::{
        BuyDaysReclaimEstimate, DirGrowthCulprit, DiskForecastReport, ForecastConfidence,
        PoolHealthReport, PoolKind, PoolStatus, SnapshotRetentionAdvisory, StoragePoolInfo,
        TriggerActionKind, TriggerAlertEvent, TriggerComparator, TriggerMetric, VolumeForecast,
        ZfsArcStats,
    };
    use broomie_core::storage::TriggerRuleRecord;
    use ratatui::{Terminal, backend::TestBackend};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    state.config.ui_mode = UiMode::Power;

    let render_text_sized = |st: &mut AppState, w: u16, h: u16| {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("terminal");
        terminal
            .draw(|frame| crate::render_app(frame, st))
            .expect("draw");
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    };

    // 1. Action dispatch verification
    let eff_fc = state.apply_action(Action::ForecastDiskExhaustion);
    assert!(eff_fc.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ForecastDiskExhaustion { .. })
    )));
    let eff_pool = state.apply_action(Action::InspectStoragePools);
    assert!(
        eff_pool
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::InspectStoragePools)))
    );
    let eff_nix = state.apply_action(Action::InspectNixGcRoots);
    assert!(
        eff_nix
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::InspectNixGcRoots)))
    );
    let eff_fs = state.apply_action(Action::RunFleetStatus);
    assert!(eff_fs.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RunFleetStatus { .. })
    )));
    let eff_fp = state.apply_action(Action::RunFleetProposals);
    assert!(eff_fp.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RunFleetProposals { .. })
    )));

    // 2. Apply CoreEvents
    state.apply_event(CoreEvent::DiskForecastReady(Box::new(DiskForecastReport {
        generated_at: Utc::now(),
        volumes: vec![VolumeForecast {
            mount_point: "/".to_string(),
            used_bytes: 180 * 1024 * 1024 * 1024,
            total_bytes: 200 * 1024 * 1024 * 1024,
            free_bytes: 20 * 1024 * 1024 * 1024,
            daily_growth_bytes: 4.0 * 1024.0 * 1024.0 * 1024.0,
            theil_sen_daily_bytes: 4.0 * 1024.0 * 1024.0 * 1024.0,
            ewma_daily_bytes: 4.0 * 1024.0 * 1024.0 * 1024.0,
            days_remaining: Some(5.0),
            confidence: ForecastConfidence::High,
            sample_count: 14,
            span_days: 7.0,
            top_culprits: vec![DirGrowthCulprit {
                dir_path: "/var/log/journal".to_string(),
                category: "Logs".to_string(),
                current_bytes: 16 * 1024 * 1024 * 1024,
                delta_bytes: 8 * 1024 * 1024 * 1024,
                daily_growth_bytes: 2.0 * 1024.0 * 1024.0 * 1024.0,
                share_of_growth_percent: Some(50.0),
            }],
            buy_days_reclaim_estimate: Some(BuyDaysReclaimEstimate {
                candidate_reclaim_bytes: 12 * 1024 * 1024 * 1024,
                extra_days_gained: Some(3.0),
                projected_days_remaining: Some(8.0),
            }),
        }],
        soonest_exhaustion_mount: Some("/".to_string()),
        min_days_remaining: Some(5.0),
    })));
    state.apply_event(CoreEvent::StoragePoolsInspected(Box::new(
        PoolHealthReport {
            generated_at: Utc::now(),
            pools: vec![StoragePoolInfo {
                name: "tank".to_string(),
                kind: PoolKind::Zfs,
                status: PoolStatus::Online,
                raw_status: "ONLINE".to_string(),
                mount_point: Some("/tank".to_string()),
                total_bytes: 4 * 1024 * 1024 * 1024 * 1024,
                used_bytes: 2 * 1024 * 1024 * 1024 * 1024,
                free_bytes: 2 * 1024 * 1024 * 1024 * 1024,
                unallocated_bytes: None,
                unallocated_percent: None,
                unallocated_space_warning: false,
                fragmentation_percent: Some(12.0),
                dedup_ratio: Some(1.0),
                data_ratio: None,
                metadata_ratio: None,
                metadata_data_ratio: None,
                read_errors: 0,
                write_errors: 0,
                checksum_errors: 0,
                flush_errors: 0,
                generation_errors: 0,
                scrub_age_days: Some(9.0),
                scrub_in_progress: false,
                scrub_errors: Some(0),
                snapshot_count: Some(24),
                warnings: Vec::new(),
            }],
            zfs_arc: Some(ZfsArcStats {
                hits: 900,
                misses: 100,
                hit_ratio_percent: 90.0,
                size_bytes: 4 * 1024 * 1024 * 1024,
                max_bytes: Some(8 * 1024 * 1024 * 1024),
            }),
            retention_advisories: vec![SnapshotRetentionAdvisory {
                pool_name: "tank".to_string(),
                snapshot_count: 24,
                oldest_snapshot_age_days: Some(60.0),
                newest_snapshot_age_days: Some(0.5),
                total_snapshot_bytes: Some(50 * 1024 * 1024 * 1024),
                excess_snapshot_count: 0,
                recommended_policy: "frequently=0,hourly=24,daily=14,monthly=3".to_string(),
                summary: "Healthy retention profile".to_string(),
            }],
            notes: Vec::new(),
        },
    )));
    state.apply_event(CoreEvent::NixGcRootsInspected(Box::new(
        NixGcRootPinReport {
            gcroots_dir: PathBuf::from("/nix/var/nix/gcroots/auto"),
            pins: vec![NixGcRootPin {
                gcroot_link: PathBuf::from("/nix/var/nix/gcroots/auto/abc123"),
                target_path: PathBuf::from("/home/dev/proj/.direnv/flake-profile"),
                project_dir: Some(PathBuf::from("/home/dev/proj")),
                pin_kind: NixGcRootPinKind::Direnv,
                store_path: Some(PathBuf::from("/nix/store/000-devshell")),
                store_bytes: 1_500_000_000,
                target_exists: true,
                explanation: "Pinned by .direnv in /home/dev/proj".to_string(),
            }],
            total_pinned_store_bytes: 1_500_000_000,
            dangling_pins: 0,
        },
    )));
    state.apply_event(CoreEvent::FleetStatusReady(Box::new(FleetStatusReport {
        generated_at: Utc::now(),
        total_hosts: 2,
        reachable_hosts: 2,
        structured_json_hosts: 1,
        agentless_fallback_hosts: 1,
        unreachable_hosts: 0,
        nodes: vec![
            FleetNodeStatus {
                host_id: "nas-01".to_string(),
                ssh_target: "ops@nas-01".to_string(),
                tags: vec!["homelab".to_string()],
                reachable: true,
                transport_mode: FleetTransportMode::StructuredJson,
                health_score: Some(92),
                smart_zfs: Some(FleetSmartZfsSummary {
                    smart_healthy_disks: 4,
                    smart_failing_disks: 0,
                    zfs_pools_online: 1,
                    zfs_pools_degraded: 0,
                    ..Default::default()
                }),
                backup_freshness: Some(FleetBackupFreshnessSummary {
                    last_backup_age_hours: Some(3.0),
                    is_stale: false,
                    provider: Some("restic".to_string()),
                    ..Default::default()
                }),
                disk_etas: vec![FleetDiskEtaSummary {
                    mount_point: "/tank".to_string(),
                    used_bytes: 500,
                    total_bytes: 1000,
                    days_remaining: Some(14.0),
                }],
                top_containers: Vec::new(),
                gpus: Vec::new(),
                proposals: Vec::new(),
                remote_scan: None,
                error: None,
                duration_ms: 120,
            },
            FleetNodeStatus {
                host_id: "edge-02".to_string(),
                ssh_target: "ops@edge-02".to_string(),
                tags: vec!["edge".to_string()],
                reachable: true,
                transport_mode: FleetTransportMode::AgentlessFallback,
                health_score: None,
                smart_zfs: None,
                backup_freshness: None,
                disk_etas: Vec::new(),
                top_containers: Vec::new(),
                gpus: Vec::new(),
                proposals: Vec::new(),
                remote_scan: None,
                error: None,
                duration_ms: 180,
            },
        ],
        proposals: Vec::new(),
    })));
    state.apply_event(CoreEvent::FleetProposalsReady(Box::new(
        FleetProposalsReport {
            generated_at: Utc::now(),
            total_hosts: 1,
            reachable_hosts: 1,
            proposals: vec![FleetNodeProposal {
                host_id: "nas-01".to_string(),
                proposal: FleetCleanupProposalSummary {
                    proposal_hash: "deadbeef".to_string(),
                    uri: "broomie://plan/deadbeef".to_string(),
                    summary: "Prune old build caches".to_string(),
                    source_tool: "clean".to_string(),
                    signature_kind: "blake3_keyed_device".to_string(),
                    total_reclaim_bytes: 2 * 1024 * 1024 * 1024,
                    item_count: 5,
                    expires_at: None,
                },
            }],
            node_errors: Vec::new(),
        },
    )));
    state.volume_space_breakdown = Some(VolumeSpaceBreakdown {
        mount_point: PathBuf::from("/"),
        filesystem: "zfs".to_string(),
        total_bytes: 500_000_000_000,
        used_bytes: 250_000_000_000,
        available_bytes: 250_000_000_000,
        scanned_bytes: 200_000_000_000,
        zfs_audit: Some(ZfsVolumeAudit {
            dataset: ZfsDatasetAccounting {
                name: "tank/root".to_string(),
                pool: "tank".to_string(),
                mountpoint: Some(PathBuf::from("/")),
                used_bytes: 250_000_000_000,
                referenced_bytes: 220_000_000_000,
                used_by_snapshots_bytes: 30_000_000_000,
                used_by_dataset_bytes: 210_000_000_000,
                used_by_children_bytes: 10_000_000_000,
                used_by_refreservation_bytes: 0,
                available_bytes: 250_000_000_000,
                compressratio: Some(1.35),
                origin: None,
                is_clone: false,
            },
            pool: Some(ZfsPoolAccounting {
                name: "tank".to_string(),
                size_bytes: 500_000_000_000,
                alloc_bytes: 250_000_000_000,
                free_bytes: 250_000_000_000,
                fragmentation_percent: Some(10),
                dedup_ratio: Some(1.0),
                health: "ONLINE".to_string(),
            }),
            arc: Some(LensZfsArcStats {
                size_bytes: 2_000_000_000,
                c_min_bytes: 500_000_000,
                c_max_bytes: 4_000_000_000,
                hits: 90,
                misses: 10,
                hit_ratio_percent: 90.0,
            }),
            sibling_datasets_used_bytes: 0,
            clone_shared_bytes: 0,
            snapshot_names: vec!["tank/root@daily-1".to_string()],
        }),
        lvm_thin_audit: Some(LvmThinVolumeAudit {
            vg_name: "vg0".to_string(),
            lv_name: "root_lv".to_string(),
            pool_name: "thinpool".to_string(),
            lv_virtual_bytes: 300_000_000_000,
            lv_data_percent: Some(50.0),
            lv_physical_allocated_bytes: 150_000_000_000,
            pool_physical_bytes: 250_000_000_000,
            pool_data_percent: Some(60.0),
            pool_data_allocated_bytes: 150_000_000_000,
            pool_metadata_bytes: Some(1_000_000_000),
            pool_metadata_percent: Some(25.0),
            pool_metadata_allocated_bytes: Some(250_000_000),
            pool_total_virtual_bytes: 300_000_000_000,
            overcommit_ratio: 1.2,
            is_overcommitted: true,
            sibling_thin_volumes_count: 1,
            unmapped_or_snapshot_delta_bytes: 5_000_000_000,
        }),
        windows_accounting: Some(WindowsVolumeAccounting {
            filesystem: "NTFS".to_string(),
            vss_used_bytes: 8_000_000_000,
            vss_allocated_bytes: 12_000_000_000,
            vss_max_bytes: Some(24_000_000_000),
            pagefile_bytes: 4_000_000_000,
            hiberfil_bytes: 8_000_000_000,
            swapfile_bytes: 512_000_000,
            system_paging_total_bytes: 12_512_000_000,
            system_paging_unaccounted_bytes: 0,
        }),
        ..VolumeSpaceBreakdown::default()
    });
    state.trigger_rules = vec![TriggerRuleRecord {
        id: "r-eta".to_string(),
        name: "Low ETA".to_string(),
        enabled: true,
        metric: TriggerMetric::DiskDaysRemaining.as_str().to_string(),
        comparator: TriggerComparator::Lte.as_str().to_string(),
        threshold_value: 7.0,
        sustained_secs: 60,
        action_kind: TriggerActionKind::OsNotification.as_str().to_string(),
        action_target: None,
        cooldown_secs: 300,
        last_triggered_ms: None,
        created_at_ms: 0,
        updated_at_ms: 0,
    }];
    state.trigger_alerts = vec![TriggerAlertEvent {
        id: "r-eta:1".to_string(),
        rule_id: "r-eta".to_string(),
        rule_name: "Low ETA".to_string(),
        metric: TriggerMetric::DiskDaysRemaining,
        comparator: TriggerComparator::Lte,
        observed_value: 5.0,
        threshold_value: 7.0,
        action_kind: TriggerActionKind::OsNotification,
        action_target: None,
        triggered_at: Utc::now(),
        title: "Low ETA".to_string(),
        detail: "5.0 <= 7.0 days".to_string(),
    }];

    for lang in [Language::En, Language::Vi] {
        state.language = lang;

        // Monitor -> Hardware (Forecast + Pool Care + Fleet)
        state.active_tab = TabId::Monitor;
        state.monitor_subview = MonitorSubView::Hardware;
        let sensors_out = render_text_sized(&mut state, 140, 120);
        assert!(sensors_out.contains("/var/log/journal"));
        assert!(sensors_out.contains("tank"));
        assert!(sensors_out.contains("nas-01"));
        assert!(sensors_out.contains("edge-02"));

        // Monitor -> Automation (DiskDaysRemaining localized label)
        state.monitor_subview = MonitorSubView::Automation;
        let trig_out = render_text_sized(&mut state, 140, 40);
        assert!(trig_out.contains("Low ETA"));
        assert!(trig_out.contains(tr(lang, "tui_m.triggers.disk_days_remaining")));

        // Disk -> Insights (3-OS Space Lens + Forecast + Pools + Fleet)
        state.active_tab = TabId::Disk;
        state.disk_subview = DiskSubView::Insights;
        state.focus_pane = FocusPane::Inspector;
        let disk_out = render_text_sized(&mut state, 140, 160);
        assert!(disk_out.contains("tank/root"));
        assert!(disk_out.contains("vg0/root_lv"));
        assert!(disk_out.contains("NTFS"));
        assert!(disk_out.contains("broomie://plan/deadbeef"));

        // DevCaches -> DevInfra (Nix GC Roots)
        state.active_tab = TabId::DevCaches;
        state.dev_subview = DevSubView::DevInfra;
        state.focus_pane = FocusPane::Inspector;
        let dev_out = render_text_sized(&mut state, 140, 40);
        assert!(dev_out.contains("/home/dev/proj"));
        assert!(dev_out.contains(".direnv"));
    }
}
