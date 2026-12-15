#![cfg(feature = "rune-ui")]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::{
    AgentStorageEntry, AgentStorageKind, AgentStorageReport, CleanItem, CleanMethod,
    CleanerCategory, GitHygieneReport, GitRepoBloatInfo, GitWorktreeInfo, RiskLevel,
};
use broomie_core::{
    CleanItemOutcome, CleanSummary, CoreBackend, CoreEvent, DeletionMode, Language,
    MockCoreBackend, ScanProfile, ScanSummary, ThemeKind,
};
use broomie_gui::preview::{audit_runtime_layout, render_runtime_png_cpu};
use broomie_gui::state::{DevCachesSubView, DevEcosystem, GuiConfirmAction};
use broomie_gui::{GuiAction, GuiAdapter, GuiHost, GuiSection, new_headless_runtime, view_gui};
use rune::{Env, Runtime};
use tempfile::TempDir;

fn collect_a11y_labels(rt: &Runtime<broomie_gui::GuiState>) -> Vec<String> {
    let mut labels: Vec<String> = rt
        .accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, node)| node.label().map(str::to_owned))
        .collect();
    for el in rt.elements() {
        if let Some(t) = el.text {
            labels.push(t);
        }
        if let Some(l) = el.label {
            labels.push(l);
        }
    }
    labels
}

fn find_key_disabled(rt: &Runtime<broomie_gui::GuiState>, key: &str) -> bool {
    !rt.elements()
        .into_iter()
        .find(|el| el.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("expected element with key '{key}'"))
        .focusable
}

fn make_dev_item(
    id: &str,
    cleaner_id: &str,
    label: &str,
    path: &str,
    size_bytes: u64,
    method: CleanMethod,
    selected_by_default: bool,
) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: cleaner_id.to_string(),
        label: label.to_string(),
        path: PathBuf::from(path),
        allowed_root: None,
        size_bytes,
        file_count: 4,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Safe,
        method,
        selected_by_default,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }
}

#[test]
fn dev_caches_post_clean_report_displays_paths_commands_freed_bytes_and_survives_rescan() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::DevCaches;

    let item_cargo = make_dev_item(
        "dev.rust:cargo",
        "dev.rust",
        "Cargo Registry Cache",
        "/Users/dev/.cargo/registry/cache",
        50_000_000,
        CleanMethod::FileDelete,
        true,
    );
    let item_uv = make_dev_item(
        "dev.python:uv_prune",
        "dev.python",
        "uv Cache Prune",
        "/Users/dev/.cache/uv",
        20_000_000,
        CleanMethod::CliCommand {
            program: "uv".to_string(),
            args: vec!["cache".to_string(), "prune".to_string()],
        },
        true,
    );
    let item_go = make_dev_item(
        "dev.go:modcache",
        "dev.go",
        "Go Module Cache",
        "/Users/dev/go/pkg/mod",
        15_000_000,
        CleanMethod::CliCommand {
            program: "go".to_string(),
            args: vec!["clean".to_string(), "-modcache".to_string()],
        },
        true,
    );
    let item_docker = make_dev_item(
        "dev.vm_compact:docker_builder_prune",
        "dev.vm_compact",
        "Container VM Cache",
        "/var/lib/docker",
        10_000_000,
        CleanMethod::CliCommand {
            program: "docker".to_string(),
            args: vec!["builder".to_string(), "prune".to_string(), "-f".to_string()],
        },
        true,
    );

    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Dev,
        items: vec![
            item_cargo.clone(),
            item_uv.clone(),
            item_go.clone(),
            item_docker.clone(),
        ],
        total_bytes: 95_000_000,
        selected_bytes: 95_000_000,
        duration_ms: 12,
    }));

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // Click Clean Selected -> opens Confirm Modal with item preview list
    let (cx, cy) = rt.find("dev-clean-btn").expect("dev-clean-btn");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_some());
    assert!(rt.find("confirm-clean-items-list").is_some());

    // Record metadata on dispatch & simulate Confirm -> live CleanCompleted
    rt.update(|s, tx| {
        if let Some(modal) = s.confirm_modal.clone()
            && let GuiConfirmAction::CleanItems { section, items, .. } = modal.action
        {
            s.record_pending_dev_clean_batch(section, Some(DevCachesSubView::DevCaches), &items);
        }
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute);
    });
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "dev-clean-1".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 58_000_000,
            succeeded_count: 2,
            failed_count: 1,
            skipped_count: 1,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: item_cargo.id.clone(),
                    path: item_cargo.path.clone(),
                    size_bytes: 50_000_000,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: item_uv.id.clone(),
                    path: item_uv.path.clone(),
                    size_bytes: 8_000_000,
                    outcome: "Deleted".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: item_go.id.clone(),
                    path: item_go.path.clone(),
                    size_bytes: 15_000_000,
                    outcome: "Skipped".to_string(),
                    error: Some("Active process guard: go (PID 4201)".to_string()),
                },
                CleanItemOutcome {
                    item_id: item_docker.id.clone(),
                    path: item_docker.path.clone(),
                    size_bytes: 10_000_000,
                    outcome: "Failed".to_string(),
                    error: Some("Cannot connect to the Docker daemon".to_string()),
                },
            ],
        }));
    });
    rt.frame(0.0);
    rt.frame(0.05);

    // Pending list pruned Cargo & uv; Go & Docker stay badged
    assert_eq!(rt.state.scan_summary.as_ref().unwrap().items.len(), 2);
    assert!(rt.find("dev-clean-report-card").is_some());
    assert!(rt.find("dev-clean-report-row-0").is_some());
    assert!(rt.find("dev-clean-report-row-1").is_some());
    assert!(rt.find("dev-clean-report-row-2").is_some());
    assert!(rt.find("dev-clean-report-row-3").is_some());

    let labels = collect_a11y_labels(&rt);
    assert!(
        labels.iter().any(|l| l.contains("$ uv cache prune")),
        "expected CLI command `$ uv cache prune` in clean report"
    );
    assert!(
        labels
            .iter()
            .any(|l| l.contains("/Users/dev/.cargo/registry/cache")),
        "expected exact path in clean report"
    );
    assert!(
        labels
            .iter()
            .any(|l| l.contains("Cannot connect to the Docker daemon")),
        "expected failure reason in clean report"
    );
    assert!(
        labels
            .iter()
            .any(|l| l.contains("Active process guard: go (PID 4201)")),
        "expected skip reason in clean report"
    );

    // Automatic background ScanCompleted refreshes remaining list WITHOUT hiding Clean Result Report
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Dev,
            items: vec![item_go.clone(), item_docker.clone()],
            total_bytes: 25_000_000,
            selected_bytes: 0,
            duration_ms: 8,
        }));
    });
    rt.frame(0.0);
    assert!(rt.find("dev-clean-report-card").is_some());

    // Clicking Dismiss hides the report
    let (dx, dy) = rt
        .find("dev-clean-report-dismiss-btn")
        .expect("dismiss button");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert!(rt.find("dev-clean-report-card").is_none());
}

#[test]
fn git_worktree_selection_dirty_warning_modal_primary_guard_and_removal_flow() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::GitHygiene;

    let repo_root = PathBuf::from("/Users/dev/Projects/broomie");
    let wt_primary = GitWorktreeInfo {
        repo_root: repo_root.clone(),
        worktree_name: "main-primary".to_string(),
        worktree_path: repo_root.clone(),
        gitdir_admin_path: repo_root.join(".git/worktrees/main-primary"),
        is_primary: true,
        size_bytes: 90_000_000,
        branch: Some("main".to_string()),
        ..Default::default()
    };
    let wt_clean = GitWorktreeInfo {
        repo_root: repo_root.clone(),
        worktree_name: "feat-clean".to_string(),
        worktree_path: PathBuf::from("/Users/dev/.claude/worktrees/feat-clean"),
        gitdir_admin_path: repo_root.join(".git/worktrees/feat-clean"),
        is_stale_agent_worktree: true,
        size_bytes: 12_000_000,
        branch: Some("feat/clean".to_string()),
        ..Default::default()
    };
    let wt_dirty = GitWorktreeInfo {
        repo_root: repo_root.clone(),
        worktree_name: "feat-dirty".to_string(),
        worktree_path: PathBuf::from("/Users/dev/.claude/worktrees/feat-dirty"),
        gitdir_admin_path: repo_root.join(".git/worktrees/feat-dirty"),
        is_dirty: true,
        dirty_count: 3,
        size_bytes: 8_000_000,
        branch: Some("feat/dirty".to_string()),
        ..Default::default()
    };

    let wt_clean_id = wt_clean.clean_item_id();
    let wt_dirty_id = wt_dirty.clean_item_id();
    let wt_primary_id = wt_primary.clean_item_id();

    state.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
        repos: vec![GitRepoBloatInfo {
            repo_root,
            git_dir_bytes: 90_000_000,
            objects_bytes: 80_000_000,
            lfs_bytes: 0,
            loose_objects_estimate: 300,
            is_dirty: false,
            untracked_count: 0,
            stash_count: 0,
            branch: Some("main".to_string()),
            recommendations: vec!["Run `git gc --auto`".to_string()],
            ..Default::default()
        }],
        worktrees: vec![wt_primary.clone(), wt_clean.clone(), wt_dirty.clone()],
        total_orphaned_worktree_bytes: 0,
        total_bloated_git_bytes: 0,
    })));

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // Primary worktree checkbox is disabled & badged Primary; Remove button disabled with 0 selected
    assert!(find_key_disabled(&rt, "git-worktree-check-0"));
    assert!(rt.find("git-worktree-primary-0").is_some());
    assert!(find_key_disabled(&rt, "git-hygiene-clean-wt-btn"));

    // Select All Safe -> selects feat-clean ONLY (never main-primary, never feat-dirty)
    let (sx, sy) = rt
        .find("git-hygiene-select-all-btn")
        .expect("select-all btn");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);
    assert!(!rt.state.selected_worktree_ids.contains(&wt_primary_id));
    assert!(rt.state.selected_worktree_ids.contains(&wt_clean_id));
    assert!(!rt.state.selected_worktree_ids.contains(&wt_dirty_id));
    assert!(!find_key_disabled(&rt, "git-hygiene-clean-wt-btn"));

    // Manually check dirty worktree too -> click Remove Selected Worktrees
    let (dx, dy) = rt.find("git-worktree-check-2").expect("dirty check");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert!(rt.state.selected_worktree_ids.contains(&wt_dirty_id));

    let (rx, ry) = rt
        .find("git-hygiene-clean-wt-btn")
        .expect("clean worktrees btn");
    rt.pointer_down(rx, ry);
    rt.pointer_up(rx, ry);
    rt.frame(0.0);

    // Confirmation modal opens with Dirty warning, selected worktrees list, and disabled Execute until checked
    assert!(rt.find("confirm-dirty-worktree-warning").is_some());
    assert!(rt.find("confirm-worktree-list").is_some());
    assert!(find_key_disabled(&rt, "confirm-execute-btn"));

    // Cancel preserves worktree list cleanly
    let (canx, cany) = rt.find("confirm-cancel-btn").expect("cancel btn");
    rt.pointer_down(canx, cany);
    rt.pointer_up(canx, cany);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert_eq!(rt.state.git_hygiene.as_ref().unwrap().worktrees.len(), 3);

    // Re-open, acknowledge danger checkbox, confirm -> live CleanCompleted prunes removed worktrees & renders report
    let (rx, ry) = rt
        .find("git-hygiene-clean-wt-btn")
        .expect("clean worktrees btn");
    rt.pointer_down(rx, ry);
    rt.pointer_up(rx, ry);
    rt.frame(0.0);

    let (ackx, acky) = rt.find("confirm-danger-ack").expect("danger ack checkbox");
    rt.pointer_down(ackx, acky);
    rt.pointer_up(ackx, acky);
    rt.frame(0.0);
    assert!(!find_key_disabled(&rt, "confirm-execute-btn"));

    rt.update(|s, tx| {
        if let Some(modal) = s.confirm_modal.clone()
            && let GuiConfirmAction::CleanGitWorktrees { items, .. } = modal.action
        {
            s.record_pending_dev_clean_batch(
                GuiSection::DevCaches,
                Some(DevCachesSubView::GitHygiene),
                &items,
            );
        }
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute);
    });
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "wt-clean-1".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 20_000_000,
            succeeded_count: 2,
            failed_count: 0,
            skipped_count: 0,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: wt_clean_id.clone(),
                    path: wt_clean.worktree_path.clone(),
                    size_bytes: 12_000_000,
                    outcome: "Deleted".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: wt_dirty_id.clone(),
                    path: wt_dirty.worktree_path.clone(),
                    size_bytes: 8_000_000,
                    outcome: "Deleted".to_string(),
                    error: None,
                },
            ],
        }));
    });
    rt.frame(0.0);
    rt.frame(0.05);

    // Only primary worktree remains; Clean Result Report shows both removed worktrees & git commands!
    assert_eq!(rt.state.git_hygiene.as_ref().unwrap().worktrees.len(), 1);
    assert!(rt.find("dev-clean-report-card").is_some());
    let labels = collect_a11y_labels(&rt);
    assert!(
        labels.iter().any(|l| l.contains("worktree remove")),
        "expected git worktree remove command in Clean Result Report"
    );
}

#[test]
fn dev_caches_agent_storage_and_git_worktree_zero_overflow_en_and_vi_across_viewports() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);

    for lang in [Language::En, Language::Vi] {
        for (vp_name, viewport) in [
            ("960x620", (960.0_f32, 620.0_f32)),
            ("1280x820", (1280.0_f32, 820.0_f32)),
            ("1728x1117", (1728.0_f32, 1117.0_f32)),
        ] {
            for subview in [
                DevCachesSubView::DevCaches,
                DevCachesSubView::AgentStorage,
                DevCachesSubView::GitHygiene,
            ] {
                let mut state = adapter.initial_state();
                state.config.lang = lang;
                state.section = GuiSection::DevCaches;
                state.dev_caches_subview = subview;

                let dev_item = make_dev_item(
                    "dev.uv:prune",
                    "dev.python",
                    "uv Cache Prune (Unreferenced Only)",
                    "/Users/developer/Library/Caches/uv",
                    64_000_000,
                    CleanMethod::CliCommand {
                        program: "uv".to_string(),
                        args: vec!["cache".to_string(), "prune".to_string()],
                    },
                    true,
                );
                state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
                    profile: ScanProfile::Dev,
                    items: vec![dev_item.clone()],
                    total_bytes: 64_000_000,
                    selected_bytes: 64_000_000,
                    duration_ms: 5,
                }));

                state.apply_event(CoreEvent::AgentStorageReady(Box::new(AgentStorageReport {
                    entries: vec![AgentStorageEntry {
                        id: "agent.opencode:snap".to_string(),
                        agent_name: "OpenCode Snapshot".to_string(),
                        kind: AgentStorageKind::Other,
                        path: PathBuf::from("/Users/developer/.local/share/opencode/snapshot/abc"),
                        size_bytes: 128_000_000,
                        item_count: 500,
                        age_days: 12,
                        safe_action_hint: "Trash stale snapshots".to_string(),
                        can_vacuum: false,
                        is_selected_by_default: true,
                        active_pids: Vec::new(),
                        guard_process_names: Vec::new(),
                    }],
                    total_bytes: 128_000_000,
                    advisories: vec!["Large snapshot store detected".to_string()],
                })));

                let wt = GitWorktreeInfo {
                    repo_root: PathBuf::from("/Users/developer/Work/broomie"),
                    worktree_name: "feat-agent-wt".to_string(),
                    worktree_path: PathBuf::from(
                        "/Users/developer/.claude/worktrees/feat-agent-wt",
                    ),
                    gitdir_admin_path: PathBuf::from(
                        "/Users/developer/Work/broomie/.git/worktrees/feat-agent-wt",
                    ),
                    is_dirty: true,
                    dirty_count: 2,
                    size_bytes: 32_000_000,
                    branch: Some("feat/agent-wt".to_string()),
                    ..Default::default()
                };
                state.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
                    repos: vec![GitRepoBloatInfo {
                        repo_root: PathBuf::from("/Users/developer/Work/broomie"),
                        git_dir_bytes: 120_000_000,
                        objects_bytes: 100_000_000,
                        lfs_bytes: 0,
                        loose_objects_estimate: 100,
                        is_dirty: false,
                        untracked_count: 0,
                        stash_count: 0,
                        branch: Some("main".to_string()),
                        recommendations: vec!["Run `git gc --auto`".to_string()],
                        ..Default::default()
                    }],
                    worktrees: vec![wt],
                    total_orphaned_worktree_bytes: 0,
                    total_bloated_git_bytes: 120_000_000,
                })));

                state.record_pending_dev_clean_batch(
                    GuiSection::DevCaches,
                    Some(subview),
                    std::slice::from_ref(&dev_item),
                );
                state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
                    session_id: "audit-1".to_string(),
                    mode: DeletionMode::Trash,
                    freed_bytes: 64_000_000,
                    succeeded_count: 1,
                    failed_count: 1,
                    skipped_count: 0,
                    outcomes: vec![
                        CleanItemOutcome {
                            item_id: dev_item.id.clone(),
                            path: dev_item.path.clone(),
                            size_bytes: 64_000_000,
                            outcome: "Deleted".to_string(),
                            error: None,
                        },
                        CleanItemOutcome {
                            item_id: "agent.opencode:snap".to_string(),
                            path: PathBuf::from("/Users/developer/.local/share/opencode/snapshot/abc"),
                            size_bytes: 128_000_000,
                            outcome: "Failed".to_string(),
                            error: Some("Permission denied on /Users/developer/.local/share/opencode/snapshot/abc".to_string()),
                        },
                    ],
                }));

                let mut rt = Runtime::new(
                    state,
                    view_gui,
                    viewport,
                    Env {
                        system_dark: true,
                        scale: 1.0,
                    },
                );
                rt.frame(0.0);
                rt.frame(0.05);

                let report = audit_runtime_layout(&rt, viewport);
                assert!(
                    report.overflow_elements.is_empty(),
                    "[{lang:?} {vp_name} {subview:?}] horizontal overflow detected: {:#?}",
                    report.overflow_elements
                );
                assert!(
                    report.debug_leak_texts.is_empty(),
                    "[{lang:?} {vp_name} {subview:?}] debug text leak detected: {:#?}",
                    report.debug_leak_texts
                );
                assert!(rt.find("dev-clean-report-card").is_some());
            }
        }
    }
}

#[test]
fn agent_storage_live_clean_prunes_entries_keeps_failures_and_shows_report_even_when_empty() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::AgentStorage;

    state.apply_event(CoreEvent::AgentStorageReady(Box::new(AgentStorageReport {
        entries: vec![AgentStorageEntry {
            id: "agent.opencode:cache".to_string(),
            agent_name: "OpenCode".to_string(),
            kind: AgentStorageKind::Other,
            path: PathBuf::from("/Users/dev/.cache/opencode"),
            size_bytes: 64_000_000,
            item_count: 14,
            age_days: 5,
            safe_action_hint: "Trash OpenCode cache".to_string(),
            can_vacuum: false,
            is_selected_by_default: true,
            active_pids: Vec::new(),
            guard_process_names: Vec::new(),
        }],
        total_bytes: 64_000_000,
        advisories: Vec::new(),
    })));

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);
    assert!(rt.find("agent-storage-row-0").is_some());

    let (ax, ay) = rt
        .find("agent-storage-clean-btn")
        .expect("agent-storage-clean-btn");
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    rt.frame(0.0);
    assert!(rt.find("confirm-clean-items-list").is_some());

    rt.update(|s, tx| {
        if let Some(modal) = s.confirm_modal.clone()
            && let GuiConfirmAction::CleanItems { section, items, .. } = modal.action
        {
            s.record_pending_dev_clean_batch(section, Some(DevCachesSubView::AgentStorage), &items);
        }
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute);
    });
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "ag-clean-1".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 64_000_000,
            succeeded_count: 1,
            failed_count: 0,
            skipped_count: 0,
            outcomes: vec![CleanItemOutcome {
                item_id: "agent.opencode:cache".to_string(),
                path: PathBuf::from("/Users/dev/.cache/opencode"),
                size_bytes: 64_000_000,
                outcome: "Trashed".to_string(),
                error: None,
            }],
        }));
    });
    rt.frame(0.0);
    rt.frame(0.05);

    assert!(rt.state.agent_storage.as_ref().unwrap().entries.is_empty());
    assert!(rt.find("agent-storage-row-0").is_none());
    assert!(rt.find("agent-storage-empty").is_some());
    assert!(rt.find("dev-clean-report-card").is_some());
    let labels = collect_a11y_labels(&rt);
    assert!(
        labels
            .iter()
            .any(|l| l.contains("/Users/dev/.cache/opencode")),
        "expected deleted agent cache path inside Clean Result Report"
    );
}

#[test]
fn dev_cache_and_worktree_confirm_modals_have_zero_overflow_en_and_vi() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);

    for lang in [Language::En, Language::Vi] {
        let mut state = adapter.initial_state();
        state.config.lang = lang;
        state.section = GuiSection::DevCaches;
        state.dev_caches_subview = DevCachesSubView::GitHygiene;

        let wt = GitWorktreeInfo {
            repo_root: PathBuf::from("/Users/developer/Work/broomie"),
            worktree_name: "dirty-agent-branch".to_string(),
            worktree_path: PathBuf::from("/Users/developer/.claude/worktrees/dirty-agent-branch"),
            gitdir_admin_path: PathBuf::from(
                "/Users/developer/Work/broomie/.git/worktrees/dirty-agent-branch",
            ),
            is_dirty: true,
            dirty_count: 4,
            size_bytes: 24_000_000,
            branch: Some("feat/dirty-worktree".to_string()),
            ..Default::default()
        };
        let wt_id = wt.clean_item_id();
        state.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
            repos: Vec::new(),
            worktrees: vec![wt],
            total_orphaned_worktree_bytes: 0,
            total_bloated_git_bytes: 0,
        })));
        state.toggle_worktree_selection(&wt_id);

        let mut rt = Runtime::new(
            state,
            view_gui,
            (960.0, 620.0),
            Env {
                system_dark: true,
                scale: 1.0,
            },
        );
        rt.frame(0.0);
        let (rx, ry) = rt
            .find("git-hygiene-clean-wt-btn")
            .expect("clean worktree btn");
        rt.pointer_down(rx, ry);
        rt.pointer_up(rx, ry);
        rt.frame(0.0);
        rt.frame(0.05);

        assert!(rt.find("confirm-dirty-worktree-warning").is_some());
        assert!(rt.find("confirm-worktree-list").is_some());
        let report = audit_runtime_layout(&rt, (960.0, 620.0));
        assert!(
            report.overflow_elements.is_empty(),
            "[{lang:?}] dirty worktree confirm modal overflow: {:#?}",
            report.overflow_elements
        );
    }
}

#[test]
fn developer_cleanup_ecosystem_badges_filter_chips_dry_run_and_labels_en_vi() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::DevCaches;

    let item_rust = make_dev_item(
        "eco-rust-1",
        "dev.rust",
        "Cargo Registry Cache (.crate archives)",
        "/Users/dev/.cargo/registry/cache",
        6_200_000_000,
        CleanMethod::FileDelete,
        true,
    );
    let item_go = make_dev_item(
        "eco-go-1",
        "dev.go",
        "Go Build Cache (GOCACHE)",
        "/Users/dev/.cache/go-build",
        1_800_000_000,
        CleanMethod::FileDelete,
        true,
    );
    let item_node = make_dev_item(
        "eco-node-1",
        "dev.nodejs",
        "Bun Install Cache",
        "/Users/dev/.bun/install/cache",
        900_000_000,
        CleanMethod::FileDelete,
        true,
    );
    let item_py = make_dev_item(
        "eco-py-1",
        "dev.python",
        "uv Package Cache",
        "/Users/dev/.cache/uv",
        750_000_000,
        CleanMethod::CliCommand {
            program: "uv".to_string(),
            args: vec!["cache".to_string(), "prune".to_string()],
        },
        true,
    );
    let item_ruby = make_dev_item(
        "eco-ruby-1",
        "dev.other_langs",
        "RubyGems Cache",
        "/Users/dev/.gem/cache",
        300_000_000,
        CleanMethod::FileDelete,
        true,
    );
    let item_ai = make_dev_item(
        "eco-ai-1",
        "dev.ai_dev",
        "HuggingFace Hub & Transformers Cache",
        "/Users/dev/.cache/huggingface",
        4_500_000_000,
        CleanMethod::FileDelete,
        false,
    );

    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Dev,
        items: vec![
            item_rust.clone(),
            item_go.clone(),
            item_node.clone(),
            item_py.clone(),
            item_ruby.clone(),
            item_ai.clone(),
        ],
        total_bytes: 14_450_000_000,
        selected_bytes: 9_950_000_000,
        duration_ms: 15,
    }));

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // EN label rename + Hero Strip + Ecosystem chips & item badges
    let en_labels = collect_a11y_labels(&rt);
    assert!(
        en_labels.iter().any(|l| l == "Developer Cleanup"),
        "expected 'Developer Cleanup' label in EN UI"
    );
    assert!(rt.find("dev-hero-bento").is_some());
    assert!(rt.find("dev-hero-kpi-reclaimable").is_some());
    assert!(rt.find("dev-hero-kpi-ecosystems").is_some());
    assert!(rt.find("dev-hero-kpi-selected").is_some());
    assert!(rt.find("dev-ecosystem-trigger").is_some());
    let (trig_x, trig_y) = rt.find("dev-ecosystem-trigger").expect("dev eco trigger");
    rt.pointer_down(trig_x, trig_y);
    rt.pointer_up(trig_x, trig_y);
    rt.frame(0.0);
    assert!(rt.find("dev-eco-chip-all").is_some());
    assert!(rt.find("dev-eco-chip-rust").is_some());
    assert!(rt.find("dev-eco-chip-go").is_some());
    assert!(rt.find("dev-eco-chip-nodejs").is_some());
    assert!(rt.find("dev-eco-chip-python").is_some());
    assert!(rt.find("dev-eco-chip-ruby").is_some());
    assert!(rt.find("dev-eco-chip-ai-agents").is_some());
    // Select Go while menu is open
    let (gx, gy) = rt.find("dev-eco-chip-go").expect("go chip");
    rt.pointer_down(gx, gy);
    rt.pointer_up(gx, gy);
    rt.frame(0.0);
    assert_eq!(rt.state.dev_ecosystem_filter, DevEcosystem::Go);
    assert!(rt.find("dev-item-0").is_some());
    assert!(rt.find("dev-item-1").is_none());
    // Restore All filter via trigger
    let (trig2_x, trig2_y) = rt.find("dev-ecosystem-trigger").expect("dev eco trigger 2");
    rt.pointer_down(trig2_x, trig2_y);
    rt.pointer_up(trig2_x, trig2_y);
    rt.frame(0.0);
    let (ax_init, ay_init) = rt.find("dev-eco-chip-all").expect("all chip init");
    rt.pointer_down(ax_init, ay_init);
    rt.pointer_up(ax_init, ay_init);
    rt.frame(0.0);
    assert!(rt.find("dev-item-eco-0").is_some());
    assert!(
        en_labels.iter().any(|l| l.contains("$ uv cache prune")),
        "expected CLI preview `$ uv cache prune` on item row"
    );

    // Click Go ecosystem filter menu item -> shows ONLY Go item and scopes Select All / Deselect All
    let (trig3_x, trig3_y) = rt.find("dev-ecosystem-trigger").expect("dev eco trigger 3");
    rt.pointer_down(trig3_x, trig3_y);
    rt.pointer_up(trig3_x, trig3_y);
    rt.frame(0.0);
    let (gx, gy) = rt.find("dev-eco-chip-go").expect("go chip");
    rt.pointer_down(gx, gy);
    rt.pointer_up(gx, gy);
    rt.frame(0.0);
    assert_eq!(rt.state.dev_ecosystem_filter, DevEcosystem::Go);
    assert!(rt.find("dev-item-0").is_some());
    assert!(rt.find("dev-item-1").is_none());

    // Deselect All in Go view only deselects Go, leaving Rust/Node/Py/Ruby selected
    let (sx, sy) = rt.find("dev-select-all-btn").expect("select-all btn");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);
    assert!(!rt.state.is_item_selected(&item_go.id));
    assert!(rt.state.is_item_selected(&item_rust.id));
    assert_eq!(
        rt.state.dev_cache_selection_stats().visible_selected_count,
        0
    );

    // Restore All filter
    let (trig4_x, trig4_y) = rt.find("dev-ecosystem-trigger").expect("dev eco trigger 4");
    rt.pointer_down(trig4_x, trig4_y);
    rt.pointer_up(trig4_x, trig4_y);
    rt.frame(0.0);
    let (ax, ay) = rt.find("dev-eco-chip-all").expect("all chip");
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    rt.frame(0.0);
    assert_eq!(rt.state.dev_ecosystem_filter, DevEcosystem::All);
    assert!(rt.find("dev-item-5").is_some());

    // Clicking Dry-Run opens confirm modal in DeletionMode::DryRun cleanly
    let (dx, dy) = rt.find("dev-dry-run-btn").expect("dry-run btn");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::CleanItems {
            section: GuiSection::DevCaches,
            mode: DeletionMode::DryRun,
            ..
        })
    ));

    // Close modal & switch to Vietnamese -> verify localized "Dọn dẹp Developer" label
    let (cx, cy) = rt.find("confirm-cancel-btn").expect("cancel modal");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetLanguagePreview(Language::Vi));
    });
    rt.frame(0.0);
    let vi_labels = collect_a11y_labels(&rt);
    assert!(
        vi_labels.iter().any(|l| l == "Dọn dẹp Developer"),
        "expected 'Dọn dẹp Developer' label in VI UI"
    );
}

#[test]
fn developer_cleanup_redesigned_ui_zero_overflow_across_viewports_themes_and_locales() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);

    let items = vec![
        make_dev_item(
            "ui-rust",
            "dev.rust",
            "Cargo Registry Cache (.crate archives)",
            "/Users/developer/.cargo/registry/cache",
            4_200_000_000,
            CleanMethod::FileDelete,
            true,
        ),
        make_dev_item(
            "ui-go",
            "dev.go",
            "Go Module Cache (GOMODCACHE)",
            "/Users/developer/go/pkg/mod",
            2_100_000_000,
            CleanMethod::CliCommand {
                program: "go".to_string(),
                args: vec!["clean".to_string(), "-modcache".to_string()],
            },
            true,
        ),
        make_dev_item(
            "ui-py",
            "dev.python",
            "uv Cache Prune (Unreferenced Only)",
            "/Users/developer/.cache/uv",
            1_400_000_000,
            CleanMethod::CliCommand {
                program: "uv".to_string(),
                args: vec!["cache".to_string(), "prune".to_string()],
            },
            true,
        ),
        make_dev_item(
            "ui-node",
            "dev.nodejs",
            "pnpm Store Cache",
            "/Users/developer/Library/pnpm/store",
            3_100_000_000,
            CleanMethod::FileDelete,
            true,
        ),
        make_dev_item(
            "ui-swift",
            "dev.jvm_mobile",
            "Xcode DerivedData",
            "/Users/developer/Library/Developer/Xcode/DerivedData",
            5_600_000_000,
            CleanMethod::FileDelete,
            true,
        ),
    ];

    for (vp_name, viewport, scale) in [
        ("narrow", (960.0_f32, 620.0_f32), 1.0_f32),
        ("standard", (1280.0_f32, 820.0_f32), 1.0_f32),
        ("retina", (1728.0_f32, 1117.0_f32), 2.0_f32),
    ] {
        for lang in [Language::En, Language::Vi] {
            for dark in [true, false] {
                let mut state = adapter.initial_state();
                state.config.lang = lang;
                state.config.theme = ThemeKind::Adaptive;
                state.section = GuiSection::DevCaches;
                state.dev_caches_subview = DevCachesSubView::DevCaches;
                state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
                    profile: ScanProfile::Dev,
                    items: items.clone(),
                    total_bytes: 16_400_000_000,
                    selected_bytes: 16_400_000_000,
                    duration_ms: 14,
                }));

                let mut rt = Runtime::new(
                    state,
                    view_gui,
                    viewport,
                    Env {
                        system_dark: dark,
                        scale,
                    },
                );
                rt.frame(0.0);
                rt.frame(0.05);

                let tag = format!("{vp_name}-{lang:?}-dark_{dark}");
                let report = audit_runtime_layout(&rt, viewport);
                assert_eq!(report.toolbar_count, 1, "[{tag}] expected 1 toolbar");
                assert_eq!(
                    report.empty_toolbars, 0,
                    "[{tag}] expected 0 empty toolbars"
                );
                assert!(
                    report.overflow_elements.is_empty(),
                    "[{tag}] overflow detected: {:#?}",
                    report.overflow_elements
                );
                assert!(
                    report.debug_leak_texts.is_empty(),
                    "[{tag}] debug leaks detected: {:#?}",
                    report.debug_leak_texts
                );

                if vp_name == "standard" && lang == Language::En && dark {
                    let png_dir = TempDir::new().expect("tempdir");
                    let png_path = png_dir.path().join("developer_cleanup.png");
                    let (w, h) = render_runtime_png_cpu(&mut rt, &png_path)
                        .expect("render developer cleanup PNG snapshot");
                    assert_eq!((w, h), (1280, 820));
                    assert!(std::fs::metadata(&png_path).expect("png meta").len() > 1024);
                }
            }
        }
    }
}

#[test]
fn dev_cleanup_inspect_vs_select_popover_staleness_and_sticky_dock() {
    use broomie_core::cleaners::ProjectActivityStatus;

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::DevCaches;

    let mut proj_dormant = make_dev_item(
        "proj-rust-dormant",
        "dev.rust",
        "legacy-api/target",
        "/Users/dev/Work/legacy-api/target",
        4_200_000_000,
        CleanMethod::FileDelete,
        false,
    );
    proj_dormant.activity = Some(ProjectActivityStatus::Stale { idle_days: 120 });

    let mut proj_warm = make_dev_item(
        "proj-go-warm",
        "dev.go",
        "svc-edge/build",
        "/Users/dev/Work/svc-edge/build",
        800_000_000,
        CleanMethod::FileDelete,
        false,
    );
    proj_warm.activity = Some(ProjectActivityStatus::Recent { idle_days: 10 });

    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Dev,
        items: vec![proj_dormant.clone(), proj_warm.clone()],
        total_bytes: 5_000_000_000,
        selected_bytes: 0,
        duration_ms: 9,
    }));

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // Internal SplitPane is gone; StickyActionDock and Staleness pills render cleanly.
    assert!(rt.find("dev-split").is_none());
    assert!(rt.find("dev-action-dock").is_some());
    assert!(rt.find("dev-item-staleness-0").is_some());
    assert!(rt.find("dev-item-staleness-1").is_some());

    // Clicking row body opens Global Right Inspector WITHOUT toggling checkbox selection.
    let (rx, ry) = rt.find("dev-item-0").expect("dev-item-0");
    rt.pointer_down(rx, ry);
    rt.pointer_up(rx, ry);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert_eq!(
        rt.state.selected_dev_item_id.as_deref(),
        Some("proj-rust-dormant")
    );
    assert!(!rt.state.is_item_selected("proj-rust-dormant"));
    assert!(rt.find("dev-inspector-card").is_some());

    // Clicking checkbox selects the item cleanly.
    let (cx, cy) = rt.find("dev-item-check-0").expect("dev-item-check-0");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    assert!(rt.state.is_item_selected("proj-rust-dormant"));

    // Popover settings stay hidden until trigger is clicked.
    assert!(!rt.state.dev_settings_popover_open);
    assert!(rt.find("dev-idle-days-control").is_none());
    let (px, py) = rt
        .find("dev-settings-popover-btn")
        .expect("dev-settings-popover-btn");
    rt.pointer_down(px, py);
    rt.pointer_up(px, py);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(rt.state.dev_settings_popover_open);
    assert!(rt.find("dev-idle-days-control").is_some());
    assert!(rt.find("dev-include-recent-switch").is_some());

    // Close popover cleanly before interacting with underlying stacked bar.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::CloseDevSettingsPopover);
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(!rt.state.dev_settings_popover_open);

    // Clicking stacked bar segment filters ecosystem.
    let (bx, by) = rt.find("dev-eco-bar-seg-go").expect("dev-eco-bar-seg-go");
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    rt.frame(0.0);
    assert_eq!(rt.state.dev_ecosystem_filter, DevEcosystem::Go);
}

#[test]
fn pass1_dev_subtabs_row_click_opens_inspector_and_agent_storage_badges_match_kind() {
    use broomie_core::cleaners::{AiModelEntry, AiModelInventory, AiModelRuntime};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::AiModels;
    state.widgets.inspector_pane.set_open(false);

    state.apply_event(CoreEvent::AiModelsReady(Box::new(AiModelInventory {
        models: vec![
            AiModelEntry {
                id: "ai:llama3".to_string(),
                runtime: AiModelRuntime::Ollama,
                model_name: "llama3:8b".to_string(),
                quant: Some("Q4_K_M".to_string()),
                size_bytes: 4_800_000_000,
                last_used: None,
                path: PathBuf::from("/Users/dev/.ollama/models/llama3"),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: false,
            },
            AiModelEntry {
                id: "ai:qwen2".to_string(),
                runtime: AiModelRuntime::LmStudio,
                model_name: "qwen2.5-coder:14b".to_string(),
                quant: Some("Q5_K_M".to_string()),
                size_bytes: 9_200_000_000,
                last_used: None,
                path: PathBuf::from("/Users/dev/.lmstudio/models/qwen2"),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: false,
            },
        ],
        orphan_blobs: vec![AiModelEntry {
            id: "ai:orphan-blob-1".to_string(),
            runtime: AiModelRuntime::Ollama,
            model_name: "sha256-deadbeef".to_string(),
            quant: None,
            size_bytes: 1_200_000_000,
            last_used: None,
            path: PathBuf::from("/Users/dev/.ollama/models/blobs/sha256-deadbeef"),
            blob_paths: Vec::new(),
            sha256: None,
            is_orphan: true,
        }],
        duplicate_clusters: Vec::new(),
        total_bytes: 14_000_000_000,
        orphan_bytes: 1_200_000_000,
        duplicate_reclaimable_bytes: 0,
    })));

    state.apply_event(CoreEvent::AgentStorageReady(Box::new(AgentStorageReport {
        entries: vec![
            AgentStorageEntry {
                id: "ag:cline-ckpt".to_string(),
                agent_name: "Cline".to_string(),
                kind: AgentStorageKind::ClineCheckpoints,
                path: PathBuf::from("/Users/dev/.cline/checkpoints"),
                size_bytes: 256_000_000,
                item_count: 18,
                age_days: 14,
                safe_action_hint: "Trash stale checkpoints".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:codex-logs".to_string(),
                agent_name: "Codex".to_string(),
                kind: AgentStorageKind::CodexLogs,
                path: PathBuf::from("/Users/dev/.codex/logs"),
                size_bytes: 64_000_000,
                item_count: 90,
                age_days: 7,
                safe_action_hint: "Trash old logs".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:claude-tr".to_string(),
                agent_name: "Claude Code".to_string(),
                kind: AgentStorageKind::ClaudeTranscripts,
                path: PathBuf::from("/Users/dev/.claude/projects"),
                size_bytes: 120_000_000,
                item_count: 42,
                age_days: 20,
                safe_action_hint: "Trash old session transcripts".to_string(),
                can_vacuum: false,
                is_selected_by_default: false,
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
        ],
        total_bytes: 440_000_000,
        advisories: Vec::new(),
    })));

    let repo_root = PathBuf::from("/Users/dev/Work/demo");
    let wt_a = GitWorktreeInfo {
        repo_root: repo_root.clone(),
        worktree_name: "wt-alpha".to_string(),
        worktree_path: PathBuf::from("/Users/dev/.claude/worktrees/wt-alpha"),
        gitdir_admin_path: repo_root.join(".git/worktrees/wt-alpha"),
        size_bytes: 18_000_000,
        branch: Some("feat/alpha".to_string()),
        ..Default::default()
    };
    let wt_b = GitWorktreeInfo {
        repo_root: repo_root.clone(),
        worktree_name: "wt-beta".to_string(),
        worktree_path: PathBuf::from("/Users/dev/.claude/worktrees/wt-beta"),
        gitdir_admin_path: repo_root.join(".git/worktrees/wt-beta"),
        size_bytes: 32_000_000,
        branch: Some("feat/beta".to_string()),
        ..Default::default()
    };
    let wt_b_id = wt_b.clean_item_id();
    state.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
        repos: Vec::new(),
        worktrees: vec![wt_a, wt_b],
        total_orphaned_worktree_bytes: 0,
        total_bloated_git_bytes: 0,
    })));

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // 1. AiModels (default Size Desc: row 0 = ai:qwen2 9.2GB, row 1 = ai:llama3 4.8GB)
    // Clicking row 0 opens Global Right Inspector on ai:qwen2.
    let (mx, my) = rt.find("ai-model-item-0").expect("ai-model-item-0");
    rt.pointer_down(mx, my);
    rt.pointer_up(mx, my);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert_eq!(rt.state.selected_dev_item_id.as_deref(), Some("ai:qwen2"));
    assert!(rt.find("dev-inspector-ai-model").is_some());

    // Clicking orphan blob updates inspector to ai:orphan-blob-1
    let (ox, oy) = rt.find("ai-orphan-item-0").expect("ai-orphan-item-0");
    rt.pointer_down(ox, oy);
    rt.pointer_up(ox, oy);
    rt.frame(0.0);
    assert_eq!(
        rt.state.selected_dev_item_id.as_deref(),
        Some("ai:orphan-blob-1")
    );

    // 2. AgentStorage: verify real kind badges (NOT "Stale Transcripts") & row click inspects without selecting
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetDevCachesSubView(DevCachesSubView::AgentStorage),
        );
    });
    rt.frame(0.0);
    let ag_labels = collect_a11y_labels(&rt);
    assert!(
        ag_labels.iter().any(|l| l == "Checkpoints"),
        "expected Checkpoints badge for ClineCheckpoints: {ag_labels:?}"
    );
    assert!(
        ag_labels.iter().any(|l| l == "Logs"),
        "expected Logs badge for CodexLogs: {ag_labels:?}"
    );
    assert!(
        ag_labels.iter().any(|l| l == "Session Transcripts"),
        "expected Session Transcripts badge for ClaudeTranscripts: {ag_labels:?}"
    );
    assert!(
        !ag_labels.iter().any(|l| l == "Stale Transcripts"),
        "must not label non-vacuum AgentStorage entries as generic 'Stale Transcripts'"
    );

    // AgentStorage default Size Desc: row 0 = ag:cline-ckpt (256M), row 1 = ag:claude-tr (120M), row 2 = ag:codex-logs (64M).
    let (sx, sy) = rt
        .find("agent-storage-item-2")
        .expect("agent-storage-item-2");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert_eq!(
        rt.state.selected_dev_item_id.as_deref(),
        Some("ag:codex-logs")
    );
    assert!(
        !rt.state
            .selected_agent_storage_ids
            .contains("ag:codex-logs")
    );
    assert!(rt.find("dev-inspector-agent-storage").is_some());

    // 3. GitHygiene (default Size Desc: row 0 = wt-beta 32M, row 1 = wt-alpha 18M):
    // clicking worktree row opens Global Right Inspector without toggling selection.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetDevCachesSubView(DevCachesSubView::GitHygiene),
        );
    });
    rt.frame(0.0);
    let (wx, wy) = rt.find("git-worktree-item-0").expect("git-worktree-item-0");
    rt.pointer_down(wx, wy);
    rt.pointer_up(wx, wy);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert_eq!(
        rt.state.selected_dev_item_id.as_deref(),
        Some(wt_b_id.as_str())
    );
    assert!(!rt.state.selected_worktree_ids.contains(&wt_b_id));
    assert!(rt.find("dev-inspector-git-worktree").is_some());
}

#[test]
fn dev_caches_default_permanent_uses_calm_modal_while_git_worktrees_stay_trash_and_danger_gated() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    assert_eq!(state.deletion_mode, DeletionMode::Trash);
    assert_eq!(state.dev_deletion_mode, DeletionMode::Permanent);
    assert_eq!(state.git_worktree_deletion_mode, DeletionMode::Trash);

    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::DevCaches;
    let item_rust = make_dev_item(
        "perm-rust-1",
        "dev.rust",
        "Cargo Registry Cache",
        "/Users/dev/.cargo/registry/cache",
        1_250_000_000,
        CleanMethod::FileDelete,
        true,
    );
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Dev,
        items: vec![item_rust],
        total_bytes: 1_250_000_000,
        selected_bytes: 1_250_000_000,
        duration_ms: 8,
    }));

    let wt_dirty = GitWorktreeInfo {
        repo_root: PathBuf::from("/Users/dev/repo"),
        worktree_name: "dirty-wt".to_string(),
        worktree_path: PathBuf::from("/Users/dev/.claude/worktrees/dirty-wt"),
        gitdir_admin_path: PathBuf::from("/Users/dev/repo/.git/worktrees/dirty-wt"),
        is_dirty: true,
        dirty_count: 2,
        size_bytes: 12_000_000,
        branch: Some("wip".to_string()),
        ..Default::default()
    };
    let wt_id = wt_dirty.clean_item_id();
    state.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
        repos: Vec::new(),
        worktrees: vec![wt_dirty],
        total_orphaned_worktree_bytes: 0,
        total_bloated_git_bytes: 0,
    })));
    state.toggle_worktree_selection(&wt_id);

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);

    // Click Clean Selected on DevCaches -> opens calm Permanent modal (no danger ack checkbox, enabled immediately).
    let (cx, cy) = rt.find("dev-clean-btn").expect("dev-clean-btn");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    let modal = rt
        .state
        .confirm_modal
        .as_ref()
        .expect("dev clean confirm modal");
    assert!(matches!(
        modal.action,
        GuiConfirmAction::CleanItems {
            section: GuiSection::DevCaches,
            mode: DeletionMode::Permanent,
            ..
        }
    ));
    assert!(!modal.is_danger);
    assert!(!modal.requires_checkbox);
    assert!(rt.find("confirm-dev-permanent-hint").is_some());
    assert!(rt.find("confirm-danger-ack").is_none());
    assert!(!find_key_disabled(&rt, "confirm-execute-btn"));

    // Dismiss modal, switch to GitHygiene -> stays DeletionMode::Trash & requires danger ack when dirty.
    let (canx, cany) = rt.find("confirm-cancel-btn").expect("cancel btn");
    rt.pointer_down(canx, cany);
    rt.pointer_up(canx, cany);
    rt.frame(0.0);

    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetDevCachesSubView(DevCachesSubView::GitHygiene),
        );
    });
    rt.frame(0.0);
    assert_eq!(rt.state.git_worktree_deletion_mode, DeletionMode::Trash);
    let (wx, wy) = rt
        .find("git-hygiene-clean-wt-btn")
        .expect("git-hygiene-clean-wt-btn");
    rt.pointer_down(wx, wy);
    rt.pointer_up(wx, wy);
    rt.frame(0.0);
    assert!(rt.find("confirm-danger-ack").is_some());
    assert!(find_key_disabled(&rt, "confirm-execute-btn"));
}

#[test]
fn dev_caches_ai_models_and_agent_storage_omit_trash_pill_and_coerce_mode_off_trash() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    // Simulate a legacy/injected `Trash` mode and verify coercion + rendered pills omit `Trash`.
    state.dev_deletion_mode = DeletionMode::Trash;
    assert_eq!(
        state.effective_dev_cache_deletion_mode(),
        DeletionMode::Permanent
    );
    state.section = GuiSection::DevCaches;
    assert_eq!(state.active_dev_deletion_mode(), DeletionMode::Permanent);

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    let bar_labels_within = |rt: &Runtime<broomie_gui::GuiState>| -> Vec<String> {
        let bar = rt
            .elements()
            .into_iter()
            .find(|el| el.key.as_deref() == Some("dev-deletion-mode-bar"))
            .expect("dev-deletion-mode-bar rendered");
        rt.elements()
            .into_iter()
            .filter(|el| {
                el.rect[0] >= bar.rect[0] - 1.0
                    && el.rect[0] + el.rect[2] <= bar.rect[0] + bar.rect[2] + 1.0
                    && el.rect[1] >= bar.rect[1] - 1.0
                    && el.rect[1] + el.rect[3] <= bar.rect[1] + bar.rect[3] + 1.0
            })
            .filter_map(|el| el.text.or(el.label))
            .collect()
    };

    for subview in [
        DevCachesSubView::DevCaches,
        DevCachesSubView::AiModels,
        DevCachesSubView::AgentStorage,
    ] {
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::SetDevCachesSubView(subview));
            GuiHost::dispatch_action(s, tx, GuiAction::SetDeletionMode(DeletionMode::Trash));
        });
        rt.frame(0.0);
        assert_eq!(rt.state.dev_deletion_mode, DeletionMode::Permanent);
        let pill_texts = bar_labels_within(&rt);
        assert!(
            pill_texts.iter().any(|t| t == "Dry-Run"),
            "missing Dry-Run pill on {subview:?}: {pill_texts:?}"
        );
        assert!(
            pill_texts.iter().any(|t| t == "Permanent"),
            "missing Permanent pill on {subview:?}: {pill_texts:?}"
        );
        assert!(
            !pill_texts.iter().any(|t| t == "Trash"),
            "Trash pill must not be rendered on {subview:?}: {pill_texts:?}"
        );
    }

    // GitHygiene strictly preserves Trash.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetDevCachesSubView(DevCachesSubView::GitHygiene),
        );
    });
    rt.frame(0.0);
    assert_eq!(rt.state.git_worktree_deletion_mode, DeletionMode::Trash);
    assert_eq!(rt.state.active_dev_deletion_mode(), DeletionMode::Trash);
}

#[test]
fn dev_caches_grouping_by_ecosystem_project_scope_flat_collapse_and_group_select() {
    use broomie_core::cleaners::ProjectActivityStatus;
    use broomie_gui::state::DevGroupBy;

    let mut rust_global = make_dev_item(
        "dev.rust:registry",
        "dev.rust",
        "Cargo Registry Cache",
        "/tmp/cargo/registry",
        900_000_000,
        CleanMethod::FileDelete,
        false,
    );
    rust_global.activity = None;

    let mut rust_proj = make_dev_item(
        "dev.rust.sweep:alpha",
        "dev.rust.sweep",
        "alpha-app: stale target/debug",
        "/tmp/alpha-app/target",
        1_200_000_000,
        CleanMethod::FileDelete,
        false,
    );
    rust_proj.category = CleanerCategory::DevProject;
    rust_proj.activity = Some(ProjectActivityStatus::Stale { idle_days: 45 });

    let go_global = make_dev_item(
        "dev.go:modcache",
        "dev.go",
        "Go Module Cache",
        "/tmp/go/pkg/mod",
        300_000_000,
        CleanMethod::FileDelete,
        false,
    );

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = GuiAdapter::new(backend).initial_state();
    state.config.onboarding_completed = true;
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::DevCaches;
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Dev,
        items: vec![rust_global, rust_proj, go_global],
        total_bytes: 2_400_000_000,
        selected_bytes: 0,
        duration_ms: 5,
    }));

    // Default grouping is Ecosystem, ordered by descending group bytes: Rust (2.1G) then Go (300M).
    assert_eq!(state.dev_group_by, DevGroupBy::Ecosystem);
    let eco_groups = state.grouped_dev_cache_items();
    assert_eq!(eco_groups.len(), 2);
    assert_eq!(eco_groups[0].group_key, "eco-rust");
    assert_eq!(eco_groups[0].total_bytes, 2_100_000_000);
    assert_eq!(eco_groups[1].group_key, "eco-go");

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    assert!(rt.find("dev-group-by-bar").is_some());
    assert!(rt.find("dev-group-eco-rust").is_some());
    assert!(rt.find("dev-group-eco-go").is_some());
    assert!(rt.find("dev-item-0").is_some());
    assert!(rt.find("dev-item-2").is_some());

    // Select Go group via group header button -> selects only Go item.
    let (gx, gy) = rt.find("dev-group-select-eco-go").expect("select go group");
    rt.pointer_down(gx, gy);
    rt.pointer_up(gx, gy);
    rt.frame(0.0);
    assert!(rt.state.selected_clean_ids.contains("dev.go:modcache"));
    assert!(!rt.state.selected_clean_ids.contains("dev.rust:registry"));

    // Collapse Rust group via header toggle -> hides Rust items from visual_dev_cache_items and UI!
    let (tx, ty) = rt.find("dev-group-toggle-eco-rust").expect("toggle rust");
    rt.pointer_down(tx, ty);
    rt.pointer_up(tx, ty);
    rt.frame(0.0);
    assert!(rt.state.collapsed_dev_groups.contains("eco-rust"));
    assert_eq!(rt.state.visual_dev_cache_items().len(), 1);
    assert!(rt.find("dev-item-0").is_some());
    assert!(rt.find("dev-item-1").is_none());

    // Collapse All -> all 3 items hidden behind headers, yet empty-state placeholder must NOT replace group cards!
    let (cx, cy) = rt
        .find("dev-groups-collapse-all-btn")
        .expect("collapse all");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    assert!(rt.find("dev-group-eco-rust").is_some());
    assert!(rt.find("dev-group-eco-go").is_some());
    assert!(rt.find("dev-groups-expand-all-btn").is_some());

    // Expand All -> all 3 items visible again.
    let (ex, ey) = rt.find("dev-groups-expand-all-btn").expect("expand all");
    rt.pointer_down(ex, ey);
    rt.pointer_up(ex, ey);
    rt.frame(0.0);
    assert!(rt.find("dev-item-2").is_some());

    // Switch to Project grouping -> alpha-app group + Global Caches group.
    let (gtr_x, gtr_y) = rt
        .find("dev-group-by-bar-trigger")
        .expect("group by trigger");
    rt.pointer_down(gtr_x, gtr_y);
    rt.pointer_up(gtr_x, gtr_y);
    rt.frame(0.0);
    let (px, py) = rt.find("dev-group-by-project").expect("group by project");
    rt.pointer_down(px, py);
    rt.pointer_up(px, py);
    rt.frame(0.0);
    assert_eq!(rt.state.dev_group_by, DevGroupBy::Project);
    assert!(rt.find("dev-group-project:alpha-app").is_some());
    assert!(rt.find("dev-group-project:global").is_some());

    // Switch to Flat List -> single flat list without collapsible group toggles.
    let (gtr2_x, gtr2_y) = rt
        .find("dev-group-by-bar-trigger")
        .expect("group by trigger 2");
    rt.pointer_down(gtr2_x, gtr2_y);
    rt.pointer_up(gtr2_x, gtr2_y);
    rt.frame(0.0);
    let (fx, fy) = rt.find("dev-group-by-flat").expect("group by flat");
    rt.pointer_down(fx, fy);
    rt.pointer_up(fx, fy);
    rt.frame(0.0);
    assert_eq!(rt.state.dev_group_by, DevGroupBy::Flat);
    assert!(rt.find("dev-groups-collapse-all-btn").is_none());
    assert!(rt.find("dev-item-2").is_some());
}

#[test]
fn git_hygiene_empty_worktrees_single_remove_inspector_and_repo_optimize_ui() {
    use broomie_core::cleaners::{
        GitOptimizeSummary, GitRepoOptimizeOutcome, GitRepoOptimizePreset,
    };

    let repo_bloated = PathBuf::from("/tmp/repo-bloated");
    let repo_compact = PathBuf::from("/tmp/repo-compact");
    let repo_locked = PathBuf::from("/tmp/repo-locked");

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = GuiAdapter::new(backend).initial_state();
    state.config.onboarding_completed = true;
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::GitHygiene;

    // 1. When scanning with no report yet, skeleton renders instead of misleading empty state.
    state
        .running_tasks
        .push(broomie_gui::state::RunningTaskInfo {
            slot: broomie_gui::state::TaskSlot::DevGitHygiene,
            label: "Scanning Git Hygiene".to_string(),
            detail: String::new(),
            total_steps: 1,
            completed_steps: 0,
            started_at_ms: 0,
            progress_fraction: None,
        });
    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    assert!(rt.find("git-hygiene-skeleton").is_some());
    assert!(rt.find("git-hygiene-empty").is_none());

    // 2. Report with repos but 0 worktrees ALWAYS shows `git-worktrees-card` with empty explanation!
    rt.update(|s, _| {
        s.running_tasks.clear();
        s.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
            repos: vec![GitRepoBloatInfo {
                repo_root: repo_bloated.clone(),
                git_dir_bytes: 280 * 1024 * 1024,
                objects_bytes: 260 * 1024 * 1024,
                loose_objects_estimate: 500,
                pack_bytes: 240 * 1024 * 1024,
                pack_count: 6,
                garbage_bytes: 20 * 1024 * 1024,
                recommendations: vec!["Run `git gc`".to_string()],
                ..Default::default()
            }],
            worktrees: Vec::new(),
            total_orphaned_worktree_bytes: 0,
            total_bloated_git_bytes: 280 * 1024 * 1024,
        })));
    });
    rt.frame(0.0);
    assert!(rt.find("git-worktrees-card").is_some());
    assert!(rt.find("git-worktrees-empty").is_some());
    assert!(rt.find("git-hygiene-action-dock").is_some());
    assert!(rt.find("git-hygiene-mode-dry-run").is_some());
    assert!(rt.find("git-hygiene-mode-live").is_some());

    // 3. Report with worktrees + multiple repos: test single-row Remove, untracked modal warning,
    //    lock-file guard on worktrees/repos, inspector actions, Select Bloated Repos, and Repo Optimize UI.
    let wt_untracked = GitWorktreeInfo {
        repo_root: repo_bloated.clone(),
        worktree_name: "wt-untracked".to_string(),
        worktree_path: PathBuf::from("/tmp/wt-untracked"),
        gitdir_admin_path: repo_bloated.join(".git/worktrees/wt-untracked"),
        size_bytes: 8 * 1024 * 1024,
        is_dirty: true,
        dirty_count: 2,
        untracked_count: 2,
        ahead_count: 1,
        branch: Some("feat/untracked".to_string()),
        ..Default::default()
    };
    let wt_locked_git = GitWorktreeInfo {
        repo_root: repo_bloated.clone(),
        worktree_name: "wt-git-busy".to_string(),
        worktree_path: PathBuf::from("/tmp/wt-git-busy"),
        gitdir_admin_path: repo_bloated.join(".git/worktrees/wt-git-busy"),
        size_bytes: 4 * 1024 * 1024,
        has_active_lock: true,
        active_git_pids: vec![8811],
        ..Default::default()
    };
    assert!(!wt_locked_git.is_removable());

    rt.update(|s, _| {
        s.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
            repos: vec![
                GitRepoBloatInfo {
                    repo_root: repo_bloated.clone(),
                    git_dir_bytes: 280 * 1024 * 1024,
                    objects_bytes: 260 * 1024 * 1024,
                    loose_objects_estimate: 500,
                    pack_bytes: 240 * 1024 * 1024,
                    pack_count: 6,
                    garbage_bytes: 20 * 1024 * 1024,
                    recommendations: vec!["Run `git gc`".to_string()],
                    ..Default::default()
                },
                GitRepoBloatInfo {
                    repo_root: repo_locked.clone(),
                    git_dir_bytes: 180 * 1024 * 1024,
                    objects_bytes: 170 * 1024 * 1024,
                    has_active_lock: true,
                    ..Default::default()
                },
                GitRepoBloatInfo {
                    repo_root: repo_compact.clone(),
                    git_dir_bytes: 2 * 1024 * 1024,
                    objects_bytes: 1_500_000,
                    has_commit_graph: true,
                    ..Default::default()
                },
            ],
            worktrees: vec![wt_untracked.clone(), wt_locked_git.clone()],
            total_orphaned_worktree_bytes: 0,
            total_bloated_git_bytes: 460 * 1024 * 1024,
        })));
    });
    rt.frame(0.0);

    // Inline Remove on wt_untracked opens CleanGitWorktrees modal with untracked warning; locked row disabled.
    assert!(rt.find("git-worktree-ahead-0").is_some());
    assert!(rt.find("git-worktree-lock-1").is_some());
    assert!(find_key_disabled(&rt, "git-worktree-remove-1"));
    assert!(!find_key_disabled(&rt, "git-worktree-remove-0"));
    let (rx, ry) = rt.find("git-worktree-remove-0").expect("wt remove 0");
    rt.pointer_down(rx, ry);
    rt.pointer_up(rx, ry);
    rt.frame(0.0);
    assert!(rt.find("confirm-untracked-worktree-warning").is_some());
    assert!(rt.find("confirm-dirty-worktree-warning").is_some());
    let (canx, cany) = rt.find("confirm-cancel-btn").expect("cancel");
    rt.pointer_down(canx, cany);
    rt.pointer_up(canx, cany);
    rt.frame(0.0);

    // Inspect wt_untracked -> shows dev-insp-wt-remove-btn and dev-insp-wt-toggle-sel-btn.
    let (wt_x, wt_y) = rt.find("git-worktree-item-0").expect("wt item 0");
    rt.pointer_down(wt_x, wt_y);
    rt.pointer_up(wt_x, wt_y);
    rt.settle_all();
    rt.frame(0.0);
    assert!(rt.find("dev-inspector-git-worktree").is_some());
    assert!(rt.find("dev-insp-wt-remove-btn").is_some());
    assert!(rt.find("dev-insp-wt-toggle-sel-btn").is_some());

    // Select Bloated Repos selects ONLY repo_bloated (skips repo_locked and repo_compact!).
    let (sbx, sby) = rt
        .find("git-repos-select-bloated-btn")
        .expect("select bloated repos");
    rt.pointer_down(sbx, sby);
    rt.pointer_up(sbx, sby);
    rt.frame(0.0);
    assert!(rt.state.selected_git_repo_paths.contains(&repo_bloated));
    assert!(!rt.state.selected_git_repo_paths.contains(&repo_locked));
    assert!(!rt.state.selected_git_repo_paths.contains(&repo_compact));
    assert!(find_key_disabled(&rt, "git-repo-check-1"));
    assert!(find_key_disabled(&rt, "git-repo-optimize-1"));

    // Click repo 0 -> opens dev-inspector-git-repo; select DeepRepack preset -> click Optimize -> opens modal!
    let (r0x, r0y) = rt.find("git-repo-item-0").expect("repo item 0");
    rt.pointer_down(r0x, r0y);
    rt.pointer_up(r0x, r0y);
    rt.settle_all();
    rt.frame(0.0);
    assert!(rt.find("dev-inspector-git-repo").is_some());
    let (px, py) = rt
        .find("dev-insp-repo-preset-deep")
        .expect("deep preset btn");
    rt.pointer_down(px, py);
    rt.pointer_up(px, py);
    rt.settle_all();
    rt.frame(0.0);
    assert_eq!(
        rt.state.git_repo_preset(&repo_bloated),
        GitRepoOptimizePreset::DeepRepack
    );

    let (ox, oy) = rt.find("git-repo-optimize-0").expect("repo optimize 0");
    rt.pointer_down(ox, oy);
    rt.pointer_up(ox, oy);
    rt.frame(0.0);
    assert!(rt.find("confirm-git-repo-opt-list").is_some());
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::OptimizeGitRepos { targets, dry_run: false, .. })
            if targets.len() == 1
                && targets[0].repo_root == repo_bloated
                && targets[0].preset == GitRepoOptimizePreset::DeepRepack
    ));
    let (can2x, can2y) = rt.find("confirm-cancel-btn").expect("cancel");
    rt.pointer_down(can2x, can2y);
    rt.pointer_up(can2x, can2y);
    rt.frame(0.0);

    // Applying GitReposOptimized renders git-optimize-summary-card and flags rescan.
    rt.update(|s, _| {
        s.apply_event(CoreEvent::GitReposOptimized(GitOptimizeSummary {
            dry_run: false,
            attempted: 1,
            succeeded: 1,
            skipped: 0,
            failed: 0,
            total_before_bytes: 280 * 1024 * 1024,
            total_after_bytes: 160 * 1024 * 1024,
            total_reclaimed_bytes: 120 * 1024 * 1024,
            outcomes: vec![GitRepoOptimizeOutcome {
                repo_root: repo_bloated.clone(),
                preset: GitRepoOptimizePreset::DeepRepack,
                succeeded: true,
                skipped_reason: None,
                error: None,
                before_git_bytes: 280 * 1024 * 1024,
                after_git_bytes: 160 * 1024 * 1024,
                reclaimed_bytes: 120 * 1024 * 1024,
                loose_before: 500,
                loose_after: 0,
                commands_run: vec![format!(
                    "git -C {} repack -a -d -f --depth=50 --window=250",
                    repo_bloated.display()
                )],
            }],
        }));
    });
    rt.frame(0.0);
    assert!(rt.find("git-optimize-summary-card").is_some());
    assert_eq!(
        rt.state.dev_clean_rescan_needed,
        Some(DevCachesSubView::GitHygiene)
    );
}

#[test]
fn docker_subtab_renders_3_tiers_runtime_pills_excludes_volumes_from_select_all_and_enforces_volume_danger()
 {
    use broomie_core::DevInfraInventory;
    use broomie_core::cleaners::dev::docker::{
        ContainerInventory, ContainerVolumeInfo, DockerDfBreakdown, build_docker_items_for_context,
        build_docker_network_prune_item, build_podman_items,
    };
    use broomie_gui::state::GuiState;

    fn click_btn<S: GuiHost>(rt: &mut rune::Runtime<S>, key: &str) {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("missing key {key}"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::Docker;
    state.ui_mode = broomie_gui::state::GuiUiMode::Standard;

    // Docker subview must be ordered right after DevCaches and visible in Standard + Power modes.
    assert_eq!(DevCachesSubView::ALL[1], DevCachesSubView::Docker);
    assert!(DevCachesSubView::Docker.visible_in(broomie_gui::state::GuiUiMode::Standard));
    assert!(DevCachesSubView::Docker.visible_in(broomie_gui::state::GuiUiMode::Power));

    let orb_bd = DockerDfBreakdown {
        images_bytes: 500_000_000,
        containers_bytes: 120_000_000,
        volumes_bytes: 350_000_000,
        build_cache_bytes: 200_000_000,
        other_bytes: 0,
    };
    let kiri_vols = vec![ContainerVolumeInfo {
        name: "openhands-runtime-vol".to_string(),
        driver: "local".to_string(),
        size_bytes: 350_000_000,
        links: 0,
        dangling: true,
        runtime_label: Some("OrbStack".to_string()),
    }];
    let mut items = build_docker_items_for_context(
        Some("orbstack"),
        Some("orbstack"),
        "OrbStack",
        &orb_bd,
        40_000_000,
        &kiri_vols,
        true,
    );
    if let Some(net) = build_docker_network_prune_item(
        Some("orbstack"),
        Some("orbstack"),
        "OrbStack",
        &["stale_net".to_string()],
    ) {
        items.push(net);
    }
    let podman_bd = DockerDfBreakdown {
        images_bytes: 100_000_000,
        containers_bytes: 50_000_000,
        volumes_bytes: 25_000_000,
        build_cache_bytes: 0,
        other_bytes: 0,
    };
    items.extend(build_podman_items(
        PathBuf::from("/var/lib/containers"),
        &podman_bd,
    ));
    let cargo = make_dev_item(
        "dev.rust:cargo",
        "dev.rust",
        "Cargo Cache",
        "/tmp/cargo",
        10_000_000,
        CleanMethod::FileDelete,
        true,
    );
    items.push(cargo.clone());

    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Dev,
        items,
        total_bytes: 0,
        selected_bytes: 0,
        duration_ms: 5,
    }));

    // Verify `dev.docker` is filtered out of `dev_cache_items()` into `docker_clean_items()`.
    assert_eq!(state.dev_cache_items().len(), 1);
    assert_eq!(state.dev_cache_items()[0].id, cargo.id);
    assert!(state.docker_clean_items().len() >= 11);

    let mut rt = new_headless_runtime(state, (1280.0, 920.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // 3 explicit tier cards + runtime pills + VM summary card + strictly `Dry-Run | Execute CLI Prune`
    assert!(rt.find("docker-runtime-pills").is_some());
    assert!(rt.find("docker-tier1-card").is_some());
    assert!(rt.find("docker-tier2-card").is_some());
    assert!(rt.find("docker-tier3-danger-card").is_some());
    assert!(rt.find("docker-inline-unused-volumes").is_some());
    assert!(rt.find("docker-vm-summary-card").is_some());
    assert!(rt.find("docker-mode-dry-run").is_some());
    assert!(rt.find("docker-mode-cli-prune").is_some());
    assert!(rt.find("empty-trash-quick-pill").is_none());

    let labels = collect_a11y_labels(&rt);
    assert!(labels.iter().any(|l| l.contains("Preserves Volumes")));
    assert!(labels.iter().any(|l| l.contains("openhands-runtime-vol")));

    // Select Safe -> ONLY Tier 1 Safe selected
    click_btn(&mut rt, "docker-select-safe-btn");
    assert!(
        rt.state
            .is_item_selected("dev.docker:ctx:orbstack:docker_builder_prune")
    );
    assert!(
        rt.state
            .is_item_selected("dev.docker:ctx:orbstack:docker_dangling_image_prune")
    );
    assert!(
        !rt.state
            .is_item_selected("dev.docker:ctx:orbstack:docker_network_prune")
    );
    assert!(
        !rt.state
            .is_item_selected("dev.docker:ctx:orbstack:docker_volume_prune")
    );

    // Select All (Tier 1–2) -> MUST exclude Tier 3 Volumes!
    click_btn(&mut rt, "docker-select-all-btn");
    assert!(
        !rt.state
            .is_item_selected("dev.docker:ctx:orbstack:docker_volume_prune")
    );
    assert!(!rt.state.is_item_selected("dev.docker:podman_volume_prune"));

    // Filter runtime pill to Podman -> hides OrbStack items
    click_btn(&mut rt, "docker-runtime-pill-1");
    assert!(
        rt.state
            .filtered_docker_clean_items()
            .iter()
            .all(|i| broomie_core::cleaners::extract_docker_runtime_label(i) == "Podman")
    );
    click_btn(&mut rt, "docker-runtime-pill-all");

    // Clear and explicitly opt into Volume prune -> Danger modal even in `Permanent` OR `Trash`!
    click_btn(&mut rt, "docker-clear-selection-btn");
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::ToggleCleanItem("dev.docker:ctx:orbstack:docker_volume_prune".into()),
        );
        GuiHost::dispatch_action(s, tx, GuiAction::SetDeletionMode(DeletionMode::Permanent));
        GuiHost::dispatch_action(s, tx, GuiAction::RequestCleanDevCaches);
    });
    rt.frame(0.0);

    let modal = rt
        .state
        .confirm_modal
        .as_ref()
        .expect("volume confirm modal");
    assert!(
        modal.is_danger,
        "volume prune in Permanent mode must set is_danger = true"
    );
    assert!(
        modal.requires_checkbox,
        "volume prune must require danger checkbox"
    );
    assert!(rt.find("confirm-docker-runtime-badges").is_some());
    assert!(rt.find("confirm-docker-unused-volumes-list").is_some());
    assert!(GuiState::is_irreversible_confirm_action(&modal.action));

    // Even if `mode` was somehow `DeletionMode::Trash`, Danger + checkbox + 5s countdown MUST still fire!
    let trash_vol_action = GuiConfirmAction::CleanItems {
        section: GuiSection::DevCaches,
        items: vec![
            rt.state
                .docker_clean_items()
                .into_iter()
                .find(|i| i.id == "dev.docker:ctx:orbstack:docker_volume_prune")
                .unwrap()
                .clone(),
        ],
        mode: DeletionMode::Trash,
    };
    assert!(GuiState::is_irreversible_confirm_action(&trash_vol_action));
    let trash_modal = broomie_gui::state::build_clean_items_confirm_modal(
        broomie_core::Language::En,
        match &trash_vol_action {
            GuiConfirmAction::CleanItems { items, .. } => items.clone(),
            _ => unreachable!(),
        },
        DeletionMode::Trash,
        trash_vol_action,
        broomie_core::platform::PrivilegeLevel::User,
    );
    assert!(trash_modal.is_danger);
    assert!(trash_modal.requires_checkbox);

    // Cancel and verify DryRun skips danger checkbox while still opening CLI preview modal
    click_btn(&mut rt, "confirm-cancel-btn");
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::RequestDryRunDevCaches);
    });
    rt.frame(0.0);
    let dry_modal = rt
        .state
        .confirm_modal
        .as_ref()
        .expect("dry-run confirm modal");
    assert!(!dry_modal.is_danger);
    assert!(!dry_modal.requires_checkbox);
    assert!(rt.find("confirm-clean-items-list").is_some());

    // Clicking volume item without queryable details shows explicit warning card in modal
    click_btn(&mut rt, "confirm-cancel-btn");
    let unverified_vol = make_dev_item(
        "dev.docker:ctx:kiri:docker_volume_prune",
        "dev.docker",
        "[Kiri] Unused Volumes (volume prune)",
        "/var/lib/docker",
        12_345_678,
        CleanMethod::CliCommand {
            program: "docker".into(),
            args: vec![
                "--context".into(),
                "kiri".into(),
                "volume".into(),
                "prune".into(),
                "-f".into(),
            ],
        },
        false,
    );
    rt.update(|s, tx| {
        s.dev_infra = Some(DevInfraInventory {
            containers: ContainerInventory::default(),
            ..Default::default()
        });
        s.confirm_modal = Some(broomie_gui::state::build_clean_items_confirm_modal(
            broomie_core::Language::En,
            vec![unverified_vol.clone()],
            DeletionMode::Permanent,
            GuiConfirmAction::CleanItems {
                section: GuiSection::DevCaches,
                items: vec![unverified_vol],
                mode: DeletionMode::Permanent,
            },
            broomie_core::platform::PrivilegeLevel::User,
        ));
        let _ = tx;
    });
    rt.frame(0.0);
    assert!(rt.find("confirm-docker-volume-unverified-warn").is_some());
}

#[test]
fn dev_caches_docker_phase2_apple_container_nerdctl_finch_tiers_and_volume_danger() {
    use broomie_core::DevInfraInventory;
    use broomie_core::cleaners::dev::docker::{
        APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID, APPLE_CONTAINER_PRUNE_ID,
        APPLE_CONTAINER_VOLUME_PRUNE_ID, DockerDfBreakdown, FINCH_BUILDER_PRUNE_ID,
        FINCH_SYSTEM_PRUNE_ID, FINCH_VOLUME_PRUNE_ID, NERDCTL_NETWORK_PRUNE_ID,
        NERDCTL_VOLUME_PRUNE_ID, build_apple_container_items_with_volumes,
        build_finch_items_with_volumes, build_nerdctl_items_with_volumes,
        build_nerdctl_network_prune_item, extract_docker_runtime_label,
    };
    use broomie_core::cleaners::dev::vm_compact::{
        VmCompactionPlan, VmDiskEntry, VmDiskInventory, VmDiskKind, VmDiskRuntime,
    };
    use broomie_core::cleaners::{ContainerInventory, ContainerRuntimeKind, ContainerVolumeInfo};
    use broomie_gui::state::GuiState;

    fn click_btn<S: GuiHost>(rt: &mut rune::Runtime<S>, key: &str) {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("missing key {key}"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::DevCaches;
    state.dev_caches_subview = DevCachesSubView::Docker;

    let apple_vols = vec![ContainerVolumeInfo {
        name: "apple-agent-vol".to_string(),
        driver: "local".to_string(),
        size_bytes: 250_000_000,
        links: 0,
        dangling: true,
        runtime_label: Some("Apple container".to_string()),
    }];
    let finch_vols = vec![ContainerVolumeInfo {
        name: "finch-db-vol".to_string(),
        driver: "local".to_string(),
        size_bytes: 400_000_000,
        links: 0,
        dangling: true,
        runtime_label: Some("Finch".to_string()),
    }];
    let mut merged_vols = apple_vols.clone();
    merged_vols.extend(finch_vols.clone());

    state.dev_infra = Some(DevInfraInventory {
        containers: ContainerInventory {
            runtime: Some(ContainerRuntimeKind::AppleContainer),
            runtime_label: Some("Apple container, nerdctl / containerd, Finch".to_string()),
            volumes: merged_vols,
            ..Default::default()
        },
        vm_disks: VmDiskInventory {
            disks: vec![VmDiskEntry {
                id: "finch-vm-1".to_string(),
                runtime: VmDiskRuntime::Finch,
                legacy_kind: Some(VmDiskKind::FinchDisk),
                label: "Finch VM Disk (finch)".to_string(),
                path: PathBuf::from("/Users/dev/.finch/lima/data/_disks/finch/diffdisk"),
                apparent_bytes: 20_000_000_000,
                physical_bytes: 4_000_000_000,
                reclaimable_estimate_bytes: 1_500_000_000,
                sparse_vhd_enabled: None,
                compaction_plan: VmCompactionPlan {
                    tool: "finch / qemu-img".to_string(),
                    commands: vec!["finch vm stop".to_string()],
                    requires_shutdown: true,
                    note: "Compact Finch Lima disk".to_string(),
                },
            }],
            total_physical_bytes: 4_000_000_000,
            total_apparent_bytes: 20_000_000_000,
            ..Default::default()
        },
        ..Default::default()
    });

    let bd = DockerDfBreakdown {
        images_bytes: 300_000_000,
        containers_bytes: 120_000_000,
        volumes_bytes: 250_000_000,
        build_cache_bytes: 90_000_000,
        other_bytes: 0,
    };
    let mut items = build_apple_container_items_with_volumes(
        PathBuf::from("/tmp/apple-container"),
        &bd,
        45_000_000,
        &apple_vols,
        true,
    );
    items.extend(build_nerdctl_items_with_volumes(
        PathBuf::from("/var/lib/containerd"),
        &bd,
        30_000_000,
        &[],
        true,
    ));
    if let Some(net) =
        build_nerdctl_network_prune_item(PathBuf::from("/var/lib/containerd"), &["net-a".into()])
    {
        items.push(net);
    }
    items.extend(build_finch_items_with_volumes(
        PathBuf::from("/Users/dev/.finch"),
        &bd,
        50_000_000,
        &finch_vols,
        true,
    ));

    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Dev,
        items,
        total_bytes: 0,
        selected_bytes: 0,
        duration_ms: 4,
    }));

    let rt_names: Vec<String> = state
        .docker_runtime_labels()
        .into_iter()
        .map(|(l, _, _)| l)
        .collect();
    assert_eq!(
        rt_names,
        vec![
            "Apple container".to_string(),
            "Finch".to_string(),
            "nerdctl / containerd".to_string(),
        ]
    );

    let mut rt = new_headless_runtime(state, (1280.0, 920.0));
    rt.frame(0.0);
    rt.frame(0.05);

    assert!(rt.find("docker-runtime-pills").is_some());
    assert!(rt.find("docker-vm-summary-card").is_some());

    // Select Safe -> Tier 1 Safe across Apple container + nerdctl + Finch
    click_btn(&mut rt, "docker-select-safe-btn");
    assert!(
        rt.state
            .is_item_selected(APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID)
    );
    assert!(rt.state.is_item_selected(FINCH_BUILDER_PRUNE_ID));
    assert!(!rt.state.is_item_selected(APPLE_CONTAINER_PRUNE_ID));
    assert!(!rt.state.is_item_selected(APPLE_CONTAINER_VOLUME_PRUNE_ID));

    // Select All (Tier 1-2) -> covers Tier 1-2 without conflicting overlaps, excludes Tier 3 Volumes
    click_btn(&mut rt, "docker-clear-selection-btn");
    click_btn(&mut rt, "docker-select-all-btn");
    assert!(rt.state.are_all_safe_mod_docker_items_selected());
    assert!(rt.state.is_item_selected(APPLE_CONTAINER_PRUNE_ID));
    assert!(
        rt.state.is_item_selected(NERDCTL_NETWORK_PRUNE_ID)
            || rt.state.is_item_selected("dev.docker:nerdctl_system_prune")
    );
    assert!(
        rt.state.is_item_selected(FINCH_SYSTEM_PRUNE_ID)
            ^ rt.state
                .is_item_selected("dev.docker:finch_container_prune")
    );
    assert!(!rt.state.is_item_selected(APPLE_CONTAINER_VOLUME_PRUNE_ID));
    assert!(!rt.state.is_item_selected(NERDCTL_VOLUME_PRUNE_ID));
    assert!(!rt.state.is_item_selected(FINCH_VOLUME_PRUNE_ID));

    // Filter runtime pill 0 ("Apple container")
    click_btn(&mut rt, "docker-runtime-pill-0");
    assert!(
        rt.state
            .filtered_docker_clean_items()
            .iter()
            .all(|i| extract_docker_runtime_label(i) == "Apple container")
    );
    click_btn(&mut rt, "docker-runtime-pill-all");

    // Opt into Apple container Volume prune -> enforces Danger modal + volume list + checkbox + 5s countdown
    click_btn(&mut rt, "docker-clear-selection-btn");
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::ToggleCleanItem(APPLE_CONTAINER_VOLUME_PRUNE_ID.into()),
        );
        GuiHost::dispatch_action(s, tx, GuiAction::SetDeletionMode(DeletionMode::Permanent));
        GuiHost::dispatch_action(s, tx, GuiAction::RequestCleanDevCaches);
    });
    rt.frame(0.0);

    let modal = rt
        .state
        .confirm_modal
        .as_ref()
        .expect("apple container volume modal");
    assert!(modal.is_danger);
    assert!(modal.requires_checkbox);
    assert!(GuiState::is_irreversible_confirm_action(&modal.action));
    assert!(rt.find("confirm-docker-unused-volumes-list").is_some());
    let modal_labels = collect_a11y_labels(&rt);
    assert!(modal_labels.iter().any(|l| l.contains("apple-agent-vol")));
}
