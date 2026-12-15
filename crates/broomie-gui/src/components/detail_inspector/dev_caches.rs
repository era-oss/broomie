use broomie_core::Language;
use broomie_core::cleaners::{CleanItem, CleanMethod, GitRepoOptimizePreset, RiskLevel};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::{El, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize};

use crate::components::inspector::{
    copyable_command_box_localized, empty_state, h_divider, kv_row, risk_badge, status_pill,
};
use crate::state::{
    DevCachesSubView, GuiAction, GuiState, classify_dev_ecosystem, dev_ecosystem_i18n_key,
    format_agent_storage_kind, format_bytes_localized, format_cleaner_category_localized,
    format_elevation_plan_command, format_project_staleness,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn dev_clean_method_desc(item: &CleanItem, lang: Language) -> String {
    match &item.method {
        CleanMethod::CliCommand { program, args } => {
            if args.is_empty() {
                format!("$ {program}")
            } else {
                format!("$ {program} {}", args.join(" "))
            }
        }
        CleanMethod::SqliteVacuum => tr(lang, "gui_m.fmt.dev_method_vacuum").to_string(),
        CleanMethod::SqliteDomainPrune { .. } => {
            tr(lang, "gui_m.fmt.dev_method_domain_prune").to_string()
        }
        CleanMethod::CloudDehydrate => tr(lang, "gui_m.fmt.dev_method_cloud_dehydrate").to_string(),
        CleanMethod::NativeRecycleBin => tr(lang, "gui_m.fmt.dev_method_recycle").to_string(),
        CleanMethod::FileDelete => tr(lang, "gui.detail.move_to_trash_delete").to_string(),
    }
}

fn render_dev_subview_empty<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    rescan_action: GuiAction,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    col()
        .key("dev-inspector-empty")
        .w_full()
        .gap(10.0)
        .child(empty_state(
            theme,
            "dev-inspector-empty-state",
            tr(lang, "dev.inspector.empty_title"),
            tr(lang, "dev.inspector.empty_desc"),
        ))
        .child(
            Button::new(tr(lang, "dev.scan"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, rescan_action.clone());
                })
                .build(k)
                .w_full()
                .key("dev-inspector-scan-btn"),
        )
}

pub(super) fn render_dev_caches_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    // 1. Subview-specific rich inspection when the user is on AI Models, Agent Storage,
    //    Git Hygiene, or Dev Infra tabs (or selected one of those IDs).
    match state.dev_caches_subview {
        DevCachesSubView::AiModels => {
            if let Some(inv) = &state.ai_models {
                let target_id = state.selected_dev_item_id.as_deref();
                let sorted_orphans = state.sorted_ai_orphan_blobs();
                let sorted_models = state.sorted_ai_models();
                let model_opt = target_id
                    .and_then(|id| {
                        inv.models.iter().chain(inv.orphan_blobs.iter()).find(|m| {
                            m.id == id || m.path.to_string_lossy() == id || m.model_name == id
                        })
                    })
                    .or_else(|| sorted_orphans.first().copied())
                    .or_else(|| sorted_models.first().copied());
                if let Some(m) = model_opt {
                    let eco_color = theme.ecosystem_color_by_key("ai");
                    let path = m.path.clone();
                    let copy_path = path.clone();
                    let reveal_path = path.clone();
                    return col()
                        .key("dev-inspector-ai-model")
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    el().size(4.0, 28.0)
                                        .radius(2.0)
                                        .fill(eco_color)
                                        .a11y_hidden(),
                                )
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .gap(2.0)
                                        .child(
                                            text(&m.model_name)
                                                .font(theme.ty_section)
                                                .color(k.c.text_base)
                                                .wrap(),
                                        )
                                        .child(status_pill(
                                            theme,
                                            m.runtime.display_name(),
                                            eco_color,
                                            k.c.layer_02,
                                            eco_color,
                                        )),
                                ),
                        )
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.path"),
                            path.display().to_string(),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.reclaimable"),
                            format_bytes_localized(lang, m.size_bytes),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.safety_rationale"),
                            tr(lang, "dev.inspector.moderate_hint"),
                            false,
                        ))
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .child(
                                    Button::new(tr(lang, "dev.inspector.reveal"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RevealPath(reveal_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-reveal-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.copy_path"))
                                        .variant(ButtonVariant::Ghost)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::CopyPathToClipboard(copy_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-copy-btn"),
                                ),
                        );
                }
            }
            return render_dev_subview_empty(theme, lang, GuiAction::ScanAiModels, dispatch);
        }
        DevCachesSubView::AgentStorage => {
            if let Some(rep) = &state.agent_storage {
                let target_id = state.selected_dev_item_id.as_deref();
                let sorted_entries = state.sorted_agent_storage_entries();
                let entry_opt = target_id
                    .and_then(|id| rep.entries.iter().find(|e| e.id == id))
                    .or_else(|| {
                        sorted_entries
                            .iter()
                            .copied()
                            .find(|e| state.selected_agent_storage_ids.contains(&e.id))
                    })
                    .or_else(|| sorted_entries.first().copied());
                if let Some(entry) = entry_opt {
                    let eco_color = theme.ecosystem_color_by_key(&entry.agent_name);
                    let path = entry.path.clone();
                    let reveal_path = path.clone();
                    let copy_path = path.clone();
                    let entry_id_clean = entry.id.clone();
                    let entry_id = entry.id.clone();
                    let selected = state.selected_agent_storage_ids.contains(&entry.id);
                    return col()
                        .key("dev-inspector-agent-storage")
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    el().size(4.0, 28.0)
                                        .radius(2.0)
                                        .fill(eco_color)
                                        .a11y_hidden(),
                                )
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .gap(2.0)
                                        .child(
                                            text(&entry.agent_name)
                                                .font(theme.ty_section)
                                                .color(k.c.text_base),
                                        )
                                        .child(status_pill(
                                            theme,
                                            format_agent_storage_kind(entry.kind, lang),
                                            eco_color,
                                            k.c.layer_02,
                                            eco_color,
                                        )),
                                ),
                        )
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.path"),
                            path.display().to_string(),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.reclaimable"),
                            format_bytes_localized(lang, entry.size_bytes),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.staleness"),
                            format!(
                                "{} {}",
                                entry.age_days,
                                tr(lang, "dev.inspector.stale_days_suffix")
                            ),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.safety_rationale"),
                            &entry.safe_action_hint,
                            false,
                        ))
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .child(
                                    Button::new(tr(lang, "dev.inspector.clean_now"))
                                        .variant(ButtonVariant::Submit)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            if !s
                                                .gui()
                                                .selected_agent_storage_ids
                                                .contains(&entry_id_clean)
                                            {
                                                dispatch(
                                                    s,
                                                    tx,
                                                    GuiAction::ToggleAgentStorageEntry(
                                                        entry_id_clean.clone(),
                                                    ),
                                                );
                                            }
                                            dispatch(s, tx, GuiAction::RequestCleanAgentStorage);
                                        })
                                        .build(k)
                                        .key("dev-insp-agent-clean-btn"),
                                )
                                .child(
                                    Button::new(if selected {
                                        tr(lang, "gui.cleaner.clear_sel")
                                    } else {
                                        tr(lang, "gui.disk.select")
                                    })
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ToggleAgentStorageEntry(entry_id.clone()),
                                        );
                                    })
                                    .build(k)
                                    .key("dev-insp-agent-toggle-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.reveal"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RevealPath(reveal_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-reveal-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.copy_path"))
                                        .variant(ButtonVariant::Ghost)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::CopyPathToClipboard(copy_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-copy-btn"),
                                ),
                        );
                }
            }
            return render_dev_subview_empty(theme, lang, GuiAction::ScanAgentStorage, dispatch);
        }
        DevCachesSubView::GitHygiene => {
            if let Some(rep) = &state.git_hygiene {
                let sorted_wts = state.sorted_git_worktrees();
                let sorted_repos = state.sorted_git_repos();
                let inspected_repo = state
                    .selected_git_repo_inspect
                    .as_ref()
                    .and_then(|path| rep.repos.iter().find(|r| &r.repo_root == path))
                    .or_else(|| {
                        if state.selected_dev_item_id.is_none() && sorted_wts.is_empty() {
                            sorted_repos.first().copied()
                        } else {
                            None
                        }
                    });
                if let Some(repo) = inspected_repo {
                    let eco_color = theme.ecosystem_color_by_key("git");
                    let repo_path = repo.repo_root.clone();
                    let reveal_path = repo_path.clone();
                    let copy_path = repo_path.clone();
                    let opt_path = repo_path.clone();
                    let dry_path = repo_path.clone();
                    let current_preset = state.git_repo_preset(&repo_path);
                    let safe_opt = repo.is_safe_to_optimize();

                    let mut insp = col()
                        .key("dev-inspector-git-repo")
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    el().size(4.0, 28.0)
                                        .radius(2.0)
                                        .fill(eco_color)
                                        .a11y_hidden(),
                                )
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .gap(2.0)
                                        .child(
                                            text(tr(lang, "git_hygiene.repo.inspector_title"))
                                                .font(theme.ty_section)
                                                .color(k.c.text_base)
                                                .wrap(),
                                        )
                                        .child(status_pill(
                                            theme,
                                            repo.branch.as_deref().unwrap_or("HEAD"),
                                            eco_color,
                                            k.c.layer_02,
                                            eco_color,
                                        )),
                                ),
                        )
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.path"),
                            repo_path.display().to_string(),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            ".git",
                            format_bytes_localized(lang, repo.git_dir_bytes),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "git_hygiene.repo.objects_packs"),
                            tr_fmt(
                                lang,
                                "git_hygiene.repo.objects_packs_val",
                                &[
                                    ("objects", &format_bytes_localized(lang, repo.objects_bytes)),
                                    ("packs", &format_bytes_localized(lang, repo.pack_bytes)),
                                    ("count", &broomie_i18n::format_number(lang, repo.pack_count)),
                                ],
                            ),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "git_hygiene.repo.loose_garbage"),
                            format!(
                                "{} / {}",
                                broomie_i18n::format_number(lang, repo.loose_objects_estimate),
                                format_bytes_localized(lang, repo.garbage_bytes)
                            ),
                            true,
                        ));
                    if repo.lfs_bytes > 0 {
                        insp = insp.child(kv_row(
                            theme,
                            "Git LFS",
                            format_bytes_localized(lang, repo.lfs_bytes),
                            true,
                        ));
                    }
                    insp = insp.child(kv_row(
                        theme,
                        tr(lang, "git_hygiene.repo.commit_graph"),
                        tr(
                            lang,
                            if repo.has_commit_graph {
                                "git_hygiene.repo.present"
                            } else {
                                "git_hygiene.repo.missing"
                            },
                        ),
                        false,
                    ));
                    if !repo.recommendations.is_empty() {
                        insp = insp.child(
                            text(tr(lang, "git_hygiene.repo.recommendations"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        );
                        for rec in &repo.recommendations {
                            insp = insp.child(
                                text(format!("• {rec}"))
                                    .font(k.ty.small)
                                    .color(k.c.text_base)
                                    .wrap(),
                            );
                        }
                    }

                    let mut preset_row = row().w_full().gap(6.0).flex_wrap();
                    for (preset, slug, key) in [
                        (
                            GitRepoOptimizePreset::StandardSafe,
                            "standard",
                            "git_hygiene.repo.preset.standard",
                        ),
                        (
                            GitRepoOptimizePreset::DeepRepack,
                            "deep",
                            "git_hygiene.repo.preset.deep",
                        ),
                        (
                            GitRepoOptimizePreset::LfsPrune,
                            "lfs",
                            "git_hygiene.repo.preset.lfs",
                        ),
                    ] {
                        let p_path = repo_path.clone();
                        let active = current_preset == preset;
                        preset_row = preset_row.child(
                            Button::new(tr(lang, key))
                                .variant(if active {
                                    ButtonVariant::Submit
                                } else {
                                    ButtonVariant::Outline
                                })
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::SetGitRepoOptimizePreset {
                                            repo_root: p_path.clone(),
                                            preset,
                                        },
                                    );
                                })
                                .build(k)
                                .key(format!("dev-insp-repo-preset-{slug}")),
                        );
                    }

                    return insp
                        .child(
                            text(tr(lang, "git_hygiene.repo.preset_label"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        )
                        .child(preset_row)
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .child(
                                    Button::new(tr(lang, "git_hygiene.repo.confirm_dry_run_btn"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .disabled(!safe_opt)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RequestOptimizeGitRepos {
                                                    repo_roots: Some(vec![dry_path.clone()]),
                                                    dry_run: true,
                                                },
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-repo-dryrun-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "git_hygiene.repo.optimize_btn"))
                                        .variant(ButtonVariant::Submit)
                                        .control_size(ControlSize::Small)
                                        .disabled(!safe_opt)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RequestOptimizeGitRepos {
                                                    repo_roots: Some(vec![opt_path.clone()]),
                                                    dry_run: false,
                                                },
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-repo-optimize-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.reveal"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RevealPath(reveal_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-reveal-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.copy_path"))
                                        .variant(ButtonVariant::Ghost)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::CopyPathToClipboard(copy_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-copy-btn"),
                                ),
                        );
                }

                let target_id = state.selected_dev_item_id.as_deref();
                let wt_opt = target_id
                    .and_then(|id| rep.worktrees.iter().find(|w| w.clean_item_id() == id))
                    .or_else(|| {
                        sorted_wts
                            .iter()
                            .copied()
                            .find(|w| state.selected_worktree_ids.contains(&w.clean_item_id()))
                    })
                    .or_else(|| sorted_wts.first().copied());
                if let Some(wt) = wt_opt {
                    let eco_color = theme.ecosystem_color_by_key("git");
                    let wt_id = wt.clean_item_id();
                    let wt_id_toggle = wt_id.clone();
                    let wt_id_remove = wt_id.clone();
                    let is_removable = wt.is_removable();
                    let is_selected = is_removable && state.selected_worktree_ids.contains(&wt_id);
                    let path = wt.worktree_path.clone();
                    let reveal_path = path.clone();
                    let copy_path = path.clone();
                    let mut insp = col()
                        .key("dev-inspector-git-worktree")
                        .w_full()
                        .min_w(0.0)
                        .gap(10.0)
                        .child(
                            row()
                                .w_full()
                                .gap(8.0)
                                .center_y()
                                .child(
                                    el().size(4.0, 28.0)
                                        .radius(2.0)
                                        .fill(eco_color)
                                        .a11y_hidden(),
                                )
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .gap(2.0)
                                        .child(
                                            text(&wt.worktree_name)
                                                .font(theme.ty_section)
                                                .color(k.c.text_base)
                                                .wrap(),
                                        )
                                        .child(status_pill(
                                            theme,
                                            wt.branch.as_deref().unwrap_or_else(|| {
                                                tr(lang, "gui.detail.detached_head")
                                            }),
                                            eco_color,
                                            k.c.layer_02,
                                            eco_color,
                                        )),
                                ),
                        )
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.path"),
                            path.display().to_string(),
                            true,
                        ))
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.reclaimable"),
                            format_bytes_localized(lang, wt.size_bytes),
                            true,
                        ));
                    if wt.dirty_count > 0 || wt.untracked_count > 0 || wt.ahead_count > 0 {
                        insp = insp.child(kv_row(
                            theme,
                            tr(lang, "git_hygiene.wt.git_status"),
                            tr_fmt(
                                lang,
                                "git_hygiene.wt.git_status_val",
                                &[
                                    ("dirty", &wt.dirty_count.to_string()),
                                    ("untracked", &wt.untracked_count.to_string()),
                                    ("ahead", &wt.ahead_count.to_string()),
                                ],
                            ),
                            true,
                        ));
                    }
                    if wt.has_active_lock || !wt.active_git_pids.is_empty() {
                        insp = insp.child(kv_row(
                            theme,
                            tr(lang, "git_hygiene.wt.lock_active"),
                            tr_fmt(
                                lang,
                                "git_hygiene.wt.lock_active_val",
                                &[
                                    (
                                        "locked",
                                        tr(
                                            lang,
                                            if wt.has_active_lock {
                                                "doctor.yes"
                                            } else {
                                                "doctor.no"
                                            },
                                        ),
                                    ),
                                    (
                                        "pids",
                                        &wt.active_git_pids
                                            .iter()
                                            .map(|p| p.to_string())
                                            .collect::<Vec<_>>()
                                            .join(", "),
                                    ),
                                ],
                            ),
                            true,
                        ));
                    }
                    return insp
                        .child(kv_row(
                            theme,
                            tr(lang, "dev.inspector.safety_rationale"),
                            if wt.is_orphaned || wt.is_prunable || wt.is_stale_agent_worktree {
                                tr(lang, "dev.inspector.safe_hint")
                            } else {
                                tr(lang, "dev.inspector.caution_hint")
                            },
                            false,
                        ))
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .child(
                                    Button::new(tr(lang, "git_hygiene.remove_worktree_btn"))
                                        .variant(if wt.is_dirty {
                                            ButtonVariant::Danger
                                        } else {
                                            ButtonVariant::Submit
                                        })
                                        .control_size(ControlSize::Small)
                                        .disabled(!is_removable)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RequestCleanSingleWorktree(
                                                    wt_id_remove.clone(),
                                                ),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-wt-remove-btn"),
                                )
                                .child(
                                    Button::new(tr(
                                        lang,
                                        if is_selected {
                                            "git_hygiene.deselect_all"
                                        } else {
                                            "dev.group.select"
                                        },
                                    ))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .disabled(!is_removable)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ToggleWorktreeSelection(
                                                wt_id_toggle.clone(),
                                            ),
                                        );
                                    })
                                    .build(k)
                                    .key("dev-insp-wt-toggle-sel-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.reveal"))
                                        .variant(ButtonVariant::Outline)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::RevealPath(reveal_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-reveal-btn"),
                                )
                                .child(
                                    Button::new(tr(lang, "dev.inspector.copy_path"))
                                        .variant(ButtonVariant::Ghost)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(
                                                s,
                                                tx,
                                                GuiAction::CopyPathToClipboard(copy_path.clone()),
                                            );
                                        })
                                        .build(k)
                                        .key("dev-insp-copy-btn"),
                                ),
                        );
                }
            }
            return render_dev_subview_empty(theme, lang, GuiAction::ScanGitHygiene, dispatch);
        }
        DevCachesSubView::DevInfra => {
            if let Some(infra) = &state.dev_infra {
                let eco_color = theme.ecosystem_color_by_key("docker");
                return col()
                    .key("dev-inspector-dev-infra")
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(
                                el().size(4.0, 24.0)
                                    .radius(2.0)
                                    .fill(eco_color)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(tr(lang, "dev_infra.mobile_sdk"))
                                    .font(theme.ty_section)
                                    .color(k.c.text_base),
                            ),
                    )
                    .child(kv_row(
                        theme,
                        "Xcode",
                        format_bytes_localized(lang, infra.xcode.reclaimable_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        "Android / Gradle",
                        format_bytes_localized(lang, infra.android_gradle.total_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "dev_infra.toolchains"),
                        format_bytes_localized(lang, infra.toolchains.total_dedup_bytes),
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        tr(lang, "dev.inspector.safety_rationale"),
                        tr(lang, "dev.inspector.moderate_hint"),
                        false,
                    ));
            }
            return render_dev_subview_empty(theme, lang, GuiAction::ScanDevInfra, dispatch);
        }
        DevCachesSubView::Docker => {
            if state.selected_docker_inspect_item().is_none() {
                return render_dev_subview_empty(theme, lang, GuiAction::ScanDevCaches, dispatch);
            }
        }
        DevCachesSubView::DevCaches => {}
    }

    // 2. Primary Dev Cache CleanItem inspector (Toolchain caches, Docker items & $HOME Project artifacts)
    let Some(item) = (if state.dev_caches_subview == DevCachesSubView::Docker {
        state.selected_docker_inspect_item()
    } else {
        state.selected_dev_cache_item()
    }) else {
        return col()
            .key("dev-inspector-empty")
            .w_full()
            .gap(10.0)
            .child(empty_state(
                theme,
                "dev-inspector-empty-state",
                tr(lang, "dev.inspector.empty_title"),
                tr(lang, "dev.inspector.empty_desc"),
            ))
            .child(
                Button::new(tr(lang, "dev.scan"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanDevCaches);
                    })
                    .build(k)
                    .w_full()
                    .key("dev-inspector-scan-btn"),
            );
    };

    let eco = classify_dev_ecosystem(item);
    let eco_label = tr(lang, dev_ecosystem_i18n_key(eco));
    let eco_color = theme.ecosystem_color_by_key(&item.cleaner_id);
    let selected = state.is_item_selected(&item.id);
    let item_id = item.id.clone();
    let item_id_clean = item.id.clone();
    let item_path = item.path.clone();
    let reveal_path = item.path.clone();
    let copy_path = item.path.clone();
    let exclude_pattern = item.path.display().to_string();
    let staleness = format_project_staleness(lang, item.activity.as_ref());
    let safety_hint = match item.risk {
        RiskLevel::Safe => tr(lang, "dev.inspector.safe_hint"),
        RiskLevel::Moderate => tr(lang, "dev.inspector.moderate_hint"),
        RiskLevel::Caution => tr(lang, "dev.inspector.caution_hint"),
    };

    let mut out = col()
        .key("dev-inspector-card")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    el().key("dev-inspector-eco-accent")
                        .size(4.0, 32.0)
                        .radius(2.0)
                        .fill(eco_color)
                        .a11y_hidden(),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(4.0)
                        .child(
                            text(&item.label)
                                .font(theme.ty_section)
                                .color(k.c.text_base)
                                .wrap(),
                        )
                        .child(
                            row()
                                .gap(6.0)
                                .flex_wrap()
                                .center_y()
                                .child(status_pill(
                                    theme,
                                    eco_label,
                                    eco_color,
                                    k.c.layer_02,
                                    eco_color,
                                ))
                                .child(risk_badge(theme, lang, item.risk)),
                        ),
                ),
        )
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.path"),
            item_path.display().to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.reclaimable"),
            format_bytes_localized(lang, item.size_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.files"),
            broomie_i18n::format_number(lang, item.file_count),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.staleness"),
            staleness,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.method"),
            dev_clean_method_desc(item, lang),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.category"),
            format_cleaner_category_localized(lang, item.category),
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.safety_rationale"),
            item.notes.as_deref().unwrap_or(safety_hint),
            false,
        ));

    if !item.active_pids.is_empty() {
        let pids = item
            .active_pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        out = out.child(status_pill(
            theme,
            tr_plural_fmt(
                lang,
                "gui_p.locked_active_pids",
                item.active_pids.len(),
                &[("pids", &pids)],
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }

    if let CleanMethod::CliCommand { program, args } = &item.method {
        let cmd = if args.is_empty() {
            program.clone()
        } else {
            format!("{program} {}", args.join(" "))
        };
        out = out.child(copyable_command_box_localized(
            theme,
            lang,
            "dev-inspector-cli-cmd",
            &cmd,
            tr(lang, "gui.detail.command_copied"),
            dispatch,
        ));
    }

    if let Some(plan) = &item.requires_elevation {
        out = out
            .child(kv_row(
                theme,
                tr(lang, "gui.detail.elevation"),
                &plan.description,
                false,
            ))
            .child(copyable_command_box_localized(
                theme,
                lang,
                "dev-inspector-elev-cmd",
                &format_elevation_plan_command(plan),
                tr(lang, "gui.detail.elevated_command_copied"),
                dispatch,
            ));
    }

    out.child(h_divider(theme)).child(
        row()
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .child(
                Button::new(tr(lang, "dev.inspector.clean_now"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        if !s.gui().is_item_selected(&item_id_clean) {
                            dispatch(s, tx, GuiAction::ToggleCleanItem(item_id_clean.clone()));
                        }
                        dispatch(s, tx, GuiAction::RequestCleanDevCaches);
                    })
                    .build(k)
                    .key("dev-inspector-clean-btn"),
            )
            .child(
                Button::new(if selected {
                    tr(lang, "gui.cleaner.clear_sel")
                } else {
                    tr(lang, "gui.disk.select")
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleCleanItem(item_id.clone()));
                })
                .build(k)
                .key("dev-inspector-select-btn"),
            )
            .child(
                Button::new(tr(lang, "dev.inspector.reveal"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RevealPath(reveal_path.clone()));
                    })
                    .build(k)
                    .key("dev-inspector-reveal-btn"),
            )
            .child(
                Button::new(tr(lang, "dev.inspector.copy_path"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CopyPathToClipboard(copy_path.clone()));
                    })
                    .build(k)
                    .key("dev-inspector-copy-btn"),
            )
            .child(
                Button::new(tr(lang, "dev.inspector.exclude"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::AddExcludePattern(exclude_pattern.clone()));
                    })
                    .build(k)
                    .key("dev-inspector-exclude-btn"),
            ),
    )
}
