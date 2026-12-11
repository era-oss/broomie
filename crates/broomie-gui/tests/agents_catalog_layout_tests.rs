#![cfg(feature = "rune-ui")]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::{AgentStorageEntry, AgentStorageKind, AgentStorageReport};
use broomie_core::monitor::{AgentNode, AgentRole, AgentState, AgentTreeSnapshot};
use broomie_core::{CoreBackend, Language, MockCoreBackend, supported_coding_agents_catalog};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::{GuiAdapter, GuiSection, GuiState, view_gui};
use chrono::Utc;
use rune::{Env, Runtime};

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

fn assert_agents_layout_clean(
    label: &str,
    state: GuiState,
    viewport: (f32, f32),
    dark: bool,
) -> Runtime<GuiState> {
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

    let report = audit_runtime_layout(&rt, viewport);
    assert_eq!(
        report.toolbar_count, 1,
        "[{label}] expected 1 toolbar, got {}",
        report.toolbar_count
    );
    assert_eq!(
        report.empty_toolbars, 0,
        "[{label}] expected 0 empty toolbars, got {}",
        report.empty_toolbars
    );
    assert!(
        report.overflow_elements.is_empty(),
        "[{label}] horizontal overflow detected: {:#?}",
        report.overflow_elements
    );
    assert!(
        report.debug_leak_texts.is_empty(),
        "[{label}] debug text leak detected: {:#?}",
        report.debug_leak_texts
    );
    assert!(
        rt.find("agents-supported-catalog-btn").is_some(),
        "[{label}] missing supported catalog modal trigger button"
    );
    rt
}

fn open_agents_catalog_modal(rt: &mut Runtime<GuiState>, label: &str, viewport: (f32, f32)) {
    if !rt.state.supported_agents_catalog_open {
        let (cx, cy) = rt
            .find("agents-supported-catalog-btn")
            .unwrap_or_else(|| panic!("[{label}] missing agents-supported-catalog-btn"));
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(0.0);
        rt.frame(0.05);
        assert!(
            rt.state.supported_agents_catalog_open,
            "[{label}] clicking agents-supported-catalog-btn should open modal"
        );
    }
    assert!(
        rt.find("agents-supported-catalog-modal").is_some(),
        "[{label}] missing agents-supported-catalog-modal"
    );
    assert!(
        rt.find("agents-supported-catalog-card").is_some(),
        "[{label}] missing catalog card inside modal"
    );
    assert!(
        rt.find("agents-supported-summary-pill").is_some(),
        "[{label}] missing summary pill inside modal"
    );
    let report = audit_runtime_layout(rt, viewport);
    assert_eq!(
        report.toolbar_count, 1,
        "[{label}-modal] expected 1 toolbar, got {}",
        report.toolbar_count
    );
    assert!(
        report.overflow_elements.is_empty(),
        "[{label}-modal] horizontal overflow detected: {:#?}",
        report.overflow_elements
    );
    assert!(
        report.debug_leak_texts.is_empty(),
        "[{label}-modal] debug text leak detected: {:#?}",
        report.debug_leak_texts
    );
}

#[test]
fn supported_coding_agents_renders_in_empty_state_across_viewports_and_languages() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let catalog = supported_coding_agents_catalog();

    for (label, viewport, lang, dark) in [
        (
            "empty-narrow-en",
            (960.0_f32, 620.0_f32),
            Language::En,
            true,
        ),
        ("empty-desktop-en", (1280.0, 820.0), Language::En, false),
        ("empty-wide-en", (1728.0, 1117.0), Language::En, true),
        ("empty-desktop-vi", (1280.0, 820.0), Language::Vi, true),
    ] {
        let mut state = adapter.initial_state();
        state.section = GuiSection::Agents;
        state.config.lang = lang;
        state.agents = Some(AgentTreeSnapshot::default());

        // 1. Default LiveTree state: catalog modal is closed, trigger button visible
        let mut rt = assert_agents_layout_clean(label, state, viewport, dark);
        assert!(
            rt.find("agents-empty").is_some(),
            "[{label}] empty process state missing"
        );
        assert!(
            rt.find("agents-supported-catalog-modal").is_none(),
            "[{label}] catalog modal should start closed by default"
        );

        // 2. Click `agents-supported-catalog-btn` to open modal with full 41-agent grid & zero overflow
        open_agents_catalog_modal(&mut rt, label, viewport);
        assert!(
            rt.find("agents-supported-grid").is_some(),
            "[{label}] grid missing inside modal"
        );
        assert!(
            rt.find("supported-agent-card-claude").is_some(),
            "[{label}] claude card missing"
        );
        assert!(
            rt.find("supported-agent-card-codex").is_some(),
            "[{label}] codex card missing"
        );

        let texts = collect_all_texts(&rt);
        match lang {
            Language::En => {
                assert!(texts.iter().any(|t| t.contains("Supported Coding Agents")));
                assert!(
                    texts
                        .iter()
                        .any(|t| t.contains(&format!("{} supported", catalog.len())))
                );
            }
            Language::Vi => {
                assert!(texts.iter().any(|t| t.contains("Coding Agent được hỗ trợ")));
                assert!(
                    texts
                        .iter()
                        .any(|t| t.contains(&format!("{} hỗ trợ", catalog.len())))
                );
            }
            _ => unreachable!(),
        }

        // 3. Close button dismisses modal cleanly
        let (close_x, close_y) = rt
            .find("agents-supported-catalog-close-btn")
            .unwrap_or_else(|| panic!("[{label}] missing agents-supported-catalog-close-btn"));
        rt.pointer_down(close_x, close_y);
        rt.pointer_up(close_x, close_y);
        rt.frame(0.0);
        assert!(!rt.state.supported_agents_catalog_open);
        assert!(rt.find("agents-supported-catalog-modal").is_none());
    }
}

#[test]
fn supported_coding_agents_renders_running_and_detected_statuses_and_search_filter() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Agents;

    state.apply_event(broomie_core::CoreEvent::AgentTick(AgentTreeSnapshot {
        captured_at: Utc::now(),
        roots: vec![AgentNode {
            pid: 4100,
            ppid: Some(1),
            pgid: Some(4100),
            harness_id: "claude".to_string(),
            name: "claude".to_string(),
            role: AgentRole::Harness,
            state: AgentState::Active,
            reason: "Running normally".to_string(),
            cwd: None,
            git_branch: Some("main".to_string()),
            is_git_worktree: false,
            listening_ports: Vec::new(),
            cpu_percent: 2.5,
            memory_bytes: 128 * 1024 * 1024,
            age_secs: 90,
            start_time_secs: 1000,
            children: Vec::new(),
        }],
        total_agents: 1,
        active_count: 1,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: Vec::new(),
    }));
    state.apply_event(broomie_core::CoreEvent::AgentStorageReady(Box::new(
        AgentStorageReport {
            entries: vec![AgentStorageEntry {
                id: "cur-1".to_string(),
                agent_name: "Cursor".to_string(),
                kind: AgentStorageKind::CursorStateDb,
                path: PathBuf::from("/tmp/.config/Cursor/User/globalStorage/state.vscdb"),
                size_bytes: 150 * 1024 * 1024,
                item_count: 1,
                age_days: 2,
                safe_action_hint: "SQLite VACUUM".to_string(),
                can_vacuum: true,
                is_selected_by_default: true,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            }],
            total_bytes: 150 * 1024 * 1024,
            advisories: Vec::new(),
        },
    )));

    for (label, viewport) in [
        ("active-narrow", (960.0_f32, 620.0_f32)),
        ("active-desktop", (1280.0, 820.0)),
        ("active-wide", (1728.0, 1117.0)),
    ] {
        let mut rt = assert_agents_layout_clean(label, state.clone(), viewport, true);
        assert!(rt.find("supported-agent-status-claude").is_none());
        open_agents_catalog_modal(&mut rt, label, viewport);
        assert!(rt.find("agents-supported-running-pill").is_some());
        assert!(rt.find("agents-supported-detected-pill").is_some());
        assert!(rt.find("supported-agent-status-claude").is_some());
        assert!(rt.find("supported-agent-status-cursor").is_some());
    }

    // Search query narrows visible cards cleanly inside the modal.
    let mut filtered_state = state.clone();
    filtered_state.search_query = "codex".to_string();
    filtered_state.supported_agents_catalog_open = true;
    let rt_filtered =
        assert_agents_layout_clean("search-codex", filtered_state, (1280.0, 820.0), true);
    assert!(rt_filtered.find("supported-agent-card-codex").is_some());
    assert!(rt_filtered.find("supported-agent-card-claude").is_none());

    // Unmatched search shows clean empty state without overflow inside the modal.
    let mut no_match_state = state;
    no_match_state.search_query = "zzzz-nonexistent-agent".to_string();
    no_match_state.supported_agents_catalog_open = true;
    let rt_none = assert_agents_layout_clean("search-none", no_match_state, (1280.0, 820.0), true);
    assert!(rt_none.find("agents-supported-empty").is_some());
}
