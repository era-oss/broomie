use std::collections::BTreeSet;
use std::path::PathBuf;

use broomie_core::monitor::SmartHealthGrade;
use broomie_core::storage::{InstallTraceRecord, VaultEntryRecord};
use broomie_core::{CoreEvent, DeletionMode, DiagnosticLevel};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};

use super::tasks_toasts::is_blocker_task_error_message;
use super::*;

impl GuiState {
    pub(super) fn apply_extended_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::AppFactoryResetReady { app, remnants } => {
                let lang = self.active_lang();
                let total_bytes: u64 = remnants
                    .iter()
                    .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.factory_reset_ready",
                    remnants.len(),
                    &[
                        ("app", &app.name),
                        ("bytes", &format_bytes_localized(lang, total_bytes)),
                    ],
                );
                if remnants.is_empty() {
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "nav.section.apps"),
                        tr_fmt(lang, "toast.apps.no_reset_remnants", &[("name", &app.name)]),
                        None,
                    );
                }
                self.factory_reset_preview = Some((*app, remnants));
                self.busy = false;
            }
            CoreEvent::ForcedUninstallReady { target, remnants } => {
                let lang = self.active_lang();
                let total_bytes: u64 = remnants
                    .iter()
                    .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.forced_uninstall_ready",
                    remnants.len(),
                    &[
                        ("target", &target.display().to_string()),
                        ("bytes", &format_bytes_localized(lang, total_bytes)),
                    ],
                );
                self.forced_uninstall_preview = Some((target, remnants));
                self.busy = false;
            }
            CoreEvent::SentinelLeftoverItemsReady { event_id, items } => {
                let lang = self.active_lang();
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let size_str = format_bytes_localized(lang, total_bytes);
                let id_str = event_id.to_string();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.sentinel_leftovers_status",
                    items.len(),
                    &[("id", &id_str), ("bytes", &size_str)],
                );
                self.sentinel_leftover_items = Some((event_id, items.clone()));
                if items.is_empty() {
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "toast.source.sentinel"),
                        tr_fmt(lang, "toast.sentinel.no_cleanable", &[("id", &id_str)]),
                        None,
                    );
                } else {
                    let msg = tr_plural_fmt(
                        lang,
                        "gui_p.core.sentinel_move_leftovers",
                        items.len(),
                        &[("bytes", &size_str), ("id", &id_str)],
                    );
                    self.confirm_modal = Some(GuiConfirmModal {
                        title: broomie_i18n::tr(lang, "apps.sentinel_clean_leftovers").to_string(),
                        message: msg,
                        is_danger: false,
                        requires_checkbox: false,
                        danger_acknowledged: false,
                        item_count: items.len(),
                        total_bytes,
                        mode: Some(DeletionMode::Trash),
                        action: GuiConfirmAction::CleanItems {
                            section: GuiSection::JunkRadar,
                            items,
                            mode: DeletionMode::Trash,
                        },
                    });
                }
                self.busy = false;
            }
            CoreEvent::BrowserDomainStorageReady(entries) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.browser_domains", entries.len(), &[]);
                self.browser_domains = entries;
                self.bump_cleaner_data_version();
                self.prune_domain_selection();
                self.busy = false;
            }
            CoreEvent::BrowserExtensionsReady(extensions) => {
                let lang = self.active_lang();
                let risky = extensions
                    .iter()
                    .filter(|e| !e.risk_flags.is_empty())
                    .count();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.browser_ext_summary",
                    &[
                        ("count", &extensions.len().to_string()),
                        ("risky", &risky.to_string()),
                    ],
                );
                self.browser_extensions = extensions;
                self.busy = false;
            }
            CoreEvent::PredictiveSmartReady { reports, trends } => {
                let lang = self.active_lang();
                let failing = reports
                    .iter()
                    .filter(|r| r.grade == SmartHealthGrade::Failing)
                    .count();
                let warning = reports
                    .iter()
                    .filter(|r| r.grade == SmartHealthGrade::Warning)
                    .count();
                let drives = tr_plural_fmt(lang, "gui_p.core.drives_count", reports.len(), &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.predictive_smart",
                    &[
                        ("drives", &drives),
                        ("failing", &failing.to_string()),
                        ("warning", &warning.to_string()),
                    ],
                );
                self.predictive_smart_reports = reports;
                self.predictive_smart_trends = trends;
                self.busy = false;
            }
            CoreEvent::CleanupPlanReady(plan) => {
                let lang = self.active_lang();
                let sha_short: String = plan.plan_sha256.chars().take(12).collect();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.cleanup_plan_ready",
                    plan.items.len(),
                    &[
                        ("bytes", &format_bytes_localized(lang, plan.total_bytes)),
                        ("sha", &sha_short),
                    ],
                );
                self.last_cleanup_plan = Some(*plan);
                self.busy = false;
            }
            CoreEvent::AiModelsReady(inventory) => {
                let lang = self.active_lang();
                let models = tr_plural_fmt(
                    lang,
                    "gui_p.core.ai_models_count",
                    inventory.models.len(),
                    &[],
                );
                let orphans = tr_plural_fmt(
                    lang,
                    "gui_p.core.ai_orphans_count",
                    inventory.orphan_blobs.len(),
                    &[],
                );
                let clusters = tr_plural_fmt(
                    lang,
                    "gui_p.core.dup_clusters",
                    inventory.duplicate_clusters.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.ai_models_summary",
                    &[
                        ("models", &models),
                        ("orphans", &orphans),
                        ("clusters", &clusters),
                        (
                            "bytes",
                            &format_bytes_localized(lang, inventory.total_bytes),
                        ),
                    ],
                );
                self.ai_models = Some(*inventory);
                self.bump_cleaner_data_version();
                self.reset_list_page(GuiListKind::DevAiDuplicates);
                self.reset_list_page(GuiListKind::DevAiModels);
                self.reset_list_page(GuiListKind::DevAiOrphans);
                self.busy = false;
            }
            CoreEvent::AgentStorageReady(report) => {
                let lang = self.active_lang();
                let present: BTreeSet<String> =
                    report.entries.iter().map(|e| e.id.clone()).collect();
                self.selected_agent_storage_ids
                    .retain(|id| present.contains(id));
                for entry in &report.entries {
                    if entry.is_selected_by_default {
                        self.selected_agent_storage_ids.insert(entry.id.clone());
                    }
                }
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.agent_stores",
                    report.entries.len(),
                    &[("bytes", &format_bytes_localized(lang, report.total_bytes))],
                );
                self.agent_storage = Some(*report);
                self.bump_cleaner_data_version();
                self.reset_list_page(GuiListKind::DevAgentStorage);
                self.busy = false;
            }
            CoreEvent::GitHygieneReady(report) => {
                let present: BTreeSet<String> = report
                    .worktrees
                    .iter()
                    .filter(|w| w.is_removable())
                    .map(|w| w.clean_item_id())
                    .collect();
                self.selected_worktree_ids.retain(|id| present.contains(id));
                for wt in &report.worktrees {
                    if wt.is_default_selected() {
                        self.selected_worktree_ids.insert(wt.clean_item_id());
                    }
                }
                let optimizable_repos: BTreeSet<PathBuf> = report
                    .repos
                    .iter()
                    .filter(|r| r.is_safe_to_optimize())
                    .map(|r| r.repo_root.clone())
                    .collect();
                self.selected_git_repo_paths
                    .retain(|p| optimizable_repos.contains(p));
                if let Some(insp) = &self.selected_git_repo_inspect
                    && !report.repos.iter().any(|r| &r.repo_root == insp)
                {
                    self.selected_git_repo_inspect = None;
                }
                let lang = self.active_lang();
                let orphaned = report.worktrees.iter().filter(|w| w.is_orphaned).count();
                let repos = tr_plural_fmt(lang, "gui_p.core.git_repos", report.repos.len(), &[]);
                let worktrees = tr_plural_fmt(lang, "gui_p.core.orphaned_worktrees", orphaned, &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.git_hygiene_summary",
                    &[
                        ("repos", &repos),
                        ("worktrees", &worktrees),
                        (
                            "bytes",
                            &format_bytes_localized(lang, report.total_orphaned_worktree_bytes),
                        ),
                    ],
                );
                self.git_hygiene = Some(*report);
                self.bump_cleaner_data_version();
                self.reset_list_page(GuiListKind::DevGitWorktrees);
                self.reset_list_page(GuiListKind::DevGitRepos);
                self.busy = false;
            }
            CoreEvent::GitReposOptimized(summary) => {
                let lang = self.active_lang();
                let msg = if summary.dry_run {
                    tr_plural_fmt(
                        lang,
                        "gui_p.core.git_opt_dry",
                        summary.succeeded,
                        &[(
                            "bytes",
                            &format_bytes_localized(lang, summary.total_reclaimed_bytes),
                        )],
                    )
                } else {
                    tr_fmt(
                        lang,
                        "gui_m.core.git_opt_applied",
                        &[
                            ("succeeded", &summary.succeeded.to_string()),
                            ("skipped", &summary.skipped.to_string()),
                            ("failed", &summary.failed.to_string()),
                            (
                                "before",
                                &format_bytes_localized(lang, summary.total_before_bytes),
                            ),
                            (
                                "after",
                                &format_bytes_localized(lang, summary.total_after_bytes),
                            ),
                            (
                                "reclaimed",
                                &format_bytes_localized(lang, summary.total_reclaimed_bytes),
                            ),
                        ],
                    )
                };
                self.status_message = msg.clone();
                let toast_level = if summary.failed > 0 {
                    GuiToastLevel::Error
                } else if summary.skipped > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                self.push_toast(
                    toast_level,
                    tr(lang, "git_hygiene.repo.summary_title"),
                    msg,
                    None,
                );
                if !summary.dry_run && summary.succeeded > 0 {
                    self.dev_clean_rescan_needed = Some(DevCachesSubView::GitHygiene);
                }
                self.last_git_optimize_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::DevInfraReady(inventory) => {
                let lang = self.active_lang();
                let total_entries = inventory.xcode.entries.len()
                    + inventory.android_gradle.entries.len()
                    + inventory.toolchains.entries.len()
                    + inventory.containers.images.len()
                    + inventory.vm_disks.disks.len();
                let entries_label =
                    tr_plural_fmt(lang, "gui_p.core.entries_count", total_entries, &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.dev_infra_summary",
                    &[
                        ("entries", &entries_label),
                        (
                            "bytes",
                            &format_bytes_localized(
                                lang,
                                inventory.containers.total_reclaimable_bytes,
                            ),
                        ),
                    ],
                );
                self.dev_infra = Some(*inventory);
                self.reset_list_page(GuiListKind::DevInfraXcode);
                self.reset_list_page(GuiListKind::DevInfraAndroidGradle);
                self.reset_list_page(GuiListKind::DevInfraToolchains);
                self.reset_list_page(GuiListKind::DevInfraVmDisks);
                self.busy = false;
            }
            CoreEvent::PersistenceAuditReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.persistence_audit",
                    &[
                        ("total", &report.total_count.to_string()),
                        ("unsigned", &report.unsigned_count.to_string()),
                        ("invalid", &report.invalid_sig_count.to_string()),
                        ("missing", &report.missing_binary_count.to_string()),
                    ],
                );
                self.persistence_audit = Some(*report);
                self.busy = false;
            }
            CoreEvent::VirusTotalHashReady(verdict) => {
                let flagged = verdict.malicious + verdict.suspicious;
                let level = if flagged > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Info
                };
                let lang = self.active_lang();
                self.status_message = format!("VirusTotal: {}", verdict.detail);
                self.push_toast(
                    level,
                    tr(lang, "toast.source.virustotal"),
                    verdict.detail.clone(),
                    None,
                );
                self.last_vt_verdict = Some(verdict);
                self.busy = false;
            }
            CoreEvent::FileMetadataReady(report) => {
                let lang = self.active_lang();
                let findings = tr_plural_fmt(
                    lang,
                    "gui_p.core.findings_count",
                    report.findings.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.metadata_inspect",
                    &[
                        ("findings", &findings),
                        ("gps", if report.has_gps { " [GPS]" } else { "" }),
                        (
                            "bytes",
                            &format_bytes_localized(lang, report.removable_bytes),
                        ),
                    ],
                );
                self.metadata_report = Some(*report);
                self.busy = false;
            }
            CoreEvent::MetadataScrubCompleted(results) => {
                let lang = self.active_lang();
                let scrubbed_count = results.iter().filter(|r| r.scrubbed).count();
                let dry_run = results.iter().any(|r| r.dry_run);
                let tag = if dry_run {
                    tr(lang, "gui_m.dispatch.dry_run_paren")
                } else {
                    ""
                };
                let files = tr_plural_fmt(lang, "gui_p.files_count", results.len(), &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.metadata_scrub",
                    &[
                        ("tag", tag),
                        ("files", &files),
                        ("scrubbed", &scrubbed_count.to_string()),
                    ],
                );
                self.push_toast(
                    if dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "toast.source.metadata_scrubber"),
                    self.status_message.clone(),
                    None,
                );
                self.last_scrub_results = results;
                self.busy = false;
            }
            CoreEvent::OsTracesReady(entries) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.os_traces", entries.len(), &[]);
                self.os_traces = entries;
                self.busy = false;
            }
            CoreEvent::SecretHygieneReady(report) => {
                let lang = self.active_lang();
                let findings = tr_plural_fmt(
                    lang,
                    "gui_p.core.findings_count",
                    report.findings.len(),
                    &[],
                );
                let files =
                    tr_plural_fmt(lang, "gui_p.core.scanned_files", report.scanned_files, &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.secret_hygiene",
                    &[
                        ("findings", &findings),
                        ("files", &files),
                        ("high", &report.high_count.to_string()),
                    ],
                );
                self.secret_hygiene = Some(*report);
                self.busy = false;
            }
            CoreEvent::SshKeyPermissionsFixed {
                path,
                previous_mode: _,
                new_mode,
                dry_run,
                detail,
            } => {
                if !dry_run
                    && new_mode == Some(0o600)
                    && let Some(report) = &mut self.secret_hygiene
                {
                    for f in &mut report.findings {
                        if f.path == path {
                            f.can_fix_permissions = false;
                            f.redacted_preview = "mode=0600 (fixed)".to_string();
                        }
                    }
                }
                let lang = self.active_lang();
                self.status_message = detail.clone();
                self.push_toast(
                    if dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "toast.source.ssh_permissions"),
                    detail,
                    None,
                );
                self.busy = false;
            }
            CoreEvent::PrivacyPermissionsReady(report) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.privacy_perms", report.entries.len(), &[]);
                self.privacy_permissions = Some(*report);
                self.busy = false;
            }
            CoreEvent::VolumeSanitizationReady(profile) => {
                let lang = self.active_lang();
                let unknown = tr(lang, "gui_m.core.unknown");
                let yes = tr(lang, "gui_m.core.yes");
                let no = tr(lang, "gui_m.core.no");
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.vol_sanitization",
                    &[
                        ("fs", profile.filesystem.as_deref().unwrap_or(unknown)),
                        (
                            "ssd",
                            profile
                                .is_ssd
                                .map(|b| if b { yes } else { no })
                                .unwrap_or(unknown),
                        ),
                        ("cow", if profile.is_cow_fs { yes } else { no }),
                    ],
                );
                self.volume_sanitization = Some(profile);
                self.busy = false;
            }
            CoreEvent::VolumeSpaceBreakdownReady(breakdown) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.vol_space_breakdown",
                    &[
                        (
                            "scanned",
                            &format_bytes_localized(lang, breakdown.scanned_bytes),
                        ),
                        ("used", &format_bytes_localized(lang, breakdown.used_bytes)),
                        (
                            "purgeable",
                            &format_bytes_localized(lang, breakdown.purgeable_bytes),
                        ),
                    ],
                );
                self.volume_space_breakdown = Some(*breakdown);
                self.busy = false;
            }
            CoreEvent::UniversalUpgradePlanReady(plan) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.universal_upgrade_plan",
                    &[
                        ("ready", &plan.ready_count.to_string()),
                        ("pinned", &plan.skipped_pinned_count.to_string()),
                        ("cooldown", &plan.skipped_cooldown_count.to_string()),
                        ("manual", &plan.manual_only_count.to_string()),
                    ],
                );
                for item in &plan.items {
                    if let Some(notes) = &item.candidate.release_notes
                        && !notes.is_empty()
                    {
                        self.package_release_notes.insert(
                            (
                                item.candidate.manager.to_ascii_lowercase(),
                                item.candidate.name.to_ascii_lowercase(),
                            ),
                            notes.clone(),
                        );
                    }
                }
                self.universal_upgrade_plan = Some(*plan);
                self.busy = false;
            }
            CoreEvent::PackageReleaseNotesReady {
                manager,
                name,
                url: _,
                notes,
                error,
            } => {
                let key = (manager.to_ascii_lowercase(), name.to_ascii_lowercase());
                self.package_release_notes_loading.remove(&key);
                if let Some(body) = notes {
                    self.package_release_notes_errors.remove(&key);
                    self.package_release_notes.insert(key.clone(), body);
                    self.expanded_release_notes.insert(key);
                } else if let Some(err) = error {
                    self.package_release_notes_errors.insert(key.clone(), err);
                    self.expanded_release_notes.insert(key);
                }
                self.busy = false;
            }
            CoreEvent::UniversalUpgradeApplied(res) => {
                let lang = self.active_lang();
                let tag = if res.dry_run {
                    tr(lang, "gui_m.dispatch.dry_run_paren")
                } else {
                    ""
                };
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.universal_upgrade_applied",
                    &[
                        ("tag", tag),
                        ("succeeded", &res.succeeded.to_string()),
                        ("failed", &res.failed.to_string()),
                        ("skipped", &res.skipped.to_string()),
                    ],
                );
                let level = if res.failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                self.push_toast(
                    level,
                    tr(lang, "upgrade.title"),
                    self.status_message.clone(),
                    None,
                );
                self.universal_upgrade_result = Some(*res);
                self.busy = false;
            }
            CoreEvent::MachineBundleReady { bundle, saved_path } => {
                let lang = self.active_lang();
                let path_note = saved_path
                    .as_ref()
                    .map(|p| format!(" -> {}", p.display()))
                    .unwrap_or_default();
                let pkgs = tr_plural_fmt(
                    lang,
                    "gui_p.core.packages_count",
                    bundle.packages.len(),
                    &[],
                );
                let sparkle = tr_plural_fmt(
                    lang,
                    "gui_p.core.sparkle_apps",
                    bundle.sparkle_apps.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.machine_bundle_exported",
                    &[
                        ("pkgs", &pkgs),
                        ("sparkle", &sparkle),
                        ("path_note", &path_note),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.machine_bundle"),
                    self.status_message.clone(),
                    saved_path.map(|p| p.display().to_string()),
                );
                self.machine_bundle = Some(*bundle);
                self.busy = false;
            }
            CoreEvent::MachineBundleDiffReady(diff) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.bundle_diff",
                    &[
                        ("added", &diff.added.len().to_string()),
                        ("removed", &diff.removed.len().to_string()),
                        ("changed", &diff.changed.len().to_string()),
                        ("unchanged", &diff.unchanged_count.to_string()),
                    ],
                );
                self.machine_bundle_diff = Some(*diff);
                self.busy = false;
            }
            CoreEvent::DdrescueProgress(prog) => {
                let lang = self.active_lang();
                self.recovery.imaging = true;
                if prog.thermal_paused {
                    let temp_str = prog
                        .temperature_c
                        .map(|t| format!("{t:.0}"))
                        .unwrap_or_else(|| "55+".to_string());
                    self.status_message = tr_fmt(
                        lang,
                        "ddrescue.thermal_paused_banner",
                        &[("temp", &temp_str)],
                    );
                } else {
                    self.status_message = tr_fmt(
                        lang,
                        "gui_m.core.ddrescue_progress",
                        &[
                            ("phase", format_ddrescue_phase_localized(lang, prog.phase)),
                            ("pass", &prog.pass.to_string()),
                            ("rescued", &format_bytes_localized(lang, prog.bytes_rescued)),
                            ("total", &format_bytes_localized(lang, prog.total_bytes)),
                            ("bad", &format_bytes_localized(lang, prog.bytes_bad)),
                        ],
                    );
                }
                self.recovery.ddrescue_progress = Some(prog);
            }
            CoreEvent::DdrescueCompleted(summary) => {
                let lang = self.active_lang();
                self.recovery.imaging = false;
                let level = if summary.completed && !summary.cancelled {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                let state = tr(
                    lang,
                    if summary.cancelled {
                        "gui_m.core.disk_image_paused"
                    } else {
                        "gui_m.core.disk_image_complete"
                    },
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.ddrescue_done",
                    &[
                        ("state", state),
                        (
                            "rescued",
                            &format_bytes_localized(lang, summary.bytes_rescued),
                        ),
                        ("bad", &format_bytes_localized(lang, summary.bytes_bad)),
                        ("mapfile", &summary.mapfile_path.display().to_string()),
                    ],
                );
                self.push_toast(
                    level,
                    tr(lang, "toast.source.ddrescue"),
                    self.status_message.clone(),
                    Some(summary.mapfile_path.display().to_string()),
                );
                self.recovery.ddrescue_summary = Some(*summary);
                self.busy = false;
            }
            CoreEvent::LostPartitionsReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.lost_partitions",
                    report.partitions.len(),
                    &[("source", &report.source_path.display().to_string())],
                );
                self.recovery.lost_partitions = Some(*report);
                self.busy = false;
            }
            CoreEvent::ProcessBandwidthReady(snap) => {
                let lang = self.active_lang();
                let procs = tr_plural_fmt(
                    lang,
                    "gui_p.core.processes_count",
                    snap.processes.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.process_bandwidth",
                    &[
                        (
                            "rx",
                            &format_bytes_localized(lang, snap.total_rx_bytes_per_sec),
                        ),
                        (
                            "tx",
                            &format_bytes_localized(lang, snap.total_tx_bytes_per_sec),
                        ),
                        ("procs", &procs),
                    ],
                );
                self.process_bandwidth = Some(*snap);
                self.rebuild_process_cache();
                self.busy = false;
            }
            CoreEvent::DeepSensorsReady(snap) => {
                let lang = self.active_lang();
                let gpus = tr_plural_fmt(lang, "gui_p.core.gpus_count", snap.gpus.len(), &[]);
                let procs = tr_plural_fmt(
                    lang,
                    "gui_p.core.gpu_processes",
                    snap.process_gpu_usage.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.deep_sensors",
                    &[("gpus", &gpus), ("procs", &procs)],
                );
                self.deep_sensors = Some(*snap);
                self.deep_sensors_version = self.deep_sensors_version.wrapping_add(1);
                self.busy = false;
            }
            CoreEvent::BootProfileReady(report) => {
                let lang = self.active_lang();
                let phases =
                    tr_plural_fmt(lang, "gui_p.core.boot_phases", report.phases.len(), &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.boot_profile_summary",
                    &[
                        ("ms", &report.total_boot_ms.to_string()),
                        ("phases", &phases),
                        ("slow", &report.slowest_services.len().to_string()),
                    ],
                );
                self.boot_profile = Some(*report);
                self.mark_section_loaded(GuiSection::Monitor);
                self.busy = false;
            }
            CoreEvent::InstallBaselineReady(snapshot) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.install_baseline",
                    snapshot.entries.len(),
                    &[("label", &snapshot.label)],
                );
                self.install_baseline = Some(*snapshot);
                self.busy = false;
            }
            CoreEvent::InstallDiffReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.install_diff",
                    &[
                        ("app", &report.app_name),
                        ("added", &report.added_paths.len().to_string()),
                        ("modified", &report.modified_paths.len().to_string()),
                        (
                            "bytes",
                            &format_bytes_localized(lang, report.total_added_bytes),
                        ),
                    ],
                );
                let rec = InstallTraceRecord {
                    id: report.trace_id.clone(),
                    app_name: report.app_name.clone(),
                    created_at: report.completed_at,
                    roots: report
                        .roots
                        .iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect(),
                    added_paths: report
                        .added_paths
                        .iter()
                        .map(|p| p.path.to_string_lossy().into_owned())
                        .collect(),
                    modified_paths: report
                        .modified_paths
                        .iter()
                        .map(|p| p.path.to_string_lossy().into_owned())
                        .collect(),
                    total_added_bytes: report.total_added_bytes,
                };
                self.install_traces.retain(|t| t.id != rec.id);
                self.install_traces.insert(0, rec);
                self.install_diff_report = Some(*report);
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.install_trace"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::InstallTracesReady(records) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.install_traces_loaded", records.len(), &[]);
                self.install_traces = records;
                self.busy = false;
            }
            CoreEvent::InstallTraceDeleted { id, deleted } => {
                let lang = self.active_lang();
                if deleted {
                    self.install_traces.retain(|t| t.id != id);
                    self.status_message =
                        tr_fmt(lang, "gui_m.core.install_trace_deleted", &[("id", &id)]);
                } else {
                    self.status_message =
                        tr_fmt(lang, "gui_m.core.install_trace_not_found", &[("id", &id)]);
                }
                self.busy = false;
            }
            CoreEvent::VaultProtected(outcome) => {
                let lang = self.active_lang();
                let item = &outcome.entry;
                let rec = VaultEntryRecord {
                    id: item.id.clone(),
                    original_path: item.original_path.to_string_lossy().into_owned(),
                    vault_path: item.vault_path.to_string_lossy().into_owned(),
                    size_bytes: item.size_bytes,
                    blake3_hex: item.content_hash.clone(),
                    created_at: item.created_at,
                    expires_at: item.expires_at,
                    watched_root: item.watched_root.to_string_lossy().into_owned(),
                    used_cow_clone: item.used_cow_clone,
                };
                self.recovery.vault_entries.retain(|e| e.id != rec.id);
                self.recovery.vault_entries.insert(0, rec);
                let method = tr(
                    lang,
                    if item.used_cow_clone {
                        "gui_m.core.cow_reflink"
                    } else {
                        "gui_m.core.full_copy"
                    },
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.vault_protected",
                    &[
                        ("path", &item.original_path.display().to_string()),
                        ("bytes", &format_bytes_localized(lang, item.size_bytes)),
                        ("method", method),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "vault.title"),
                    self.status_message.clone(),
                    None,
                );
                self.recovery.last_vault_protect = Some(*outcome);
                self.busy = false;
            }
            CoreEvent::VaultEntriesReady(entries) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.vault_entries_loaded", entries.len(), &[]);
                self.recovery.vault_entries = entries;
                self.busy = false;
            }
            CoreEvent::VaultRestored(outcome) => {
                let lang = self.active_lang();
                let state = tr(
                    lang,
                    if outcome.dry_run {
                        "gui_m.core.vault_preview"
                    } else {
                        "gui_m.core.disk_image_complete"
                    },
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.vault_restore",
                    &[
                        ("state", state),
                        ("dest", &outcome.destination.display().to_string()),
                        (
                            "bytes",
                            &format_bytes_localized(lang, outcome.bytes_written),
                        ),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "vault.title"),
                    self.status_message.clone(),
                    None,
                );
                self.recovery.last_vault_restore = Some(*outcome);
                self.busy = false;
            }
            CoreEvent::VaultPruned(summary) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.vault_pruned",
                    summary.removed_count,
                    &[("bytes", &format_bytes_localized(lang, summary.freed_bytes))],
                );
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "vault.title"),
                    self.status_message.clone(),
                    None,
                );
                self.recovery.last_vault_prune = Some(summary);
                self.busy = false;
            }
            CoreEvent::Mp4RepairCompleted(report) => {
                let lang = self.active_lang();
                let state = tr(
                    lang,
                    if report.dry_run {
                        "gui_m.dispatch.dry_run_paren"
                    } else {
                        "gui_m.core.disk_image_complete"
                    },
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.mp4_repair_status",
                    &[
                        ("state", state.trim()),
                        ("video", &report.reconstructed_video_samples.to_string()),
                        ("audio", &report.reconstructed_audio_samples.to_string()),
                        ("bytes", &format_bytes_localized(lang, report.bytes_written)),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "recovery.mp4_repair.title"),
                    self.status_message.clone(),
                    Some(report.output_path.display().to_string()),
                );
                self.recovery.last_mp4_repair = Some(*report);
                self.busy = false;
            }
            CoreEvent::SpaceReclaimedAnalyticsReady(analytics) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.analytics_reclaimed",
                    analytics.total_items as usize,
                    &[
                        ("days", &analytics.days.to_string()),
                        (
                            "bytes",
                            &format_bytes_localized(lang, analytics.total_bytes),
                        ),
                    ],
                );
                self.space_reclaimed_analytics = Some(*analytics);
                self.tray_analytics_dirty = false;
                self.last_space_reclaimed_fetch = Some(std::time::Instant::now());
                self.busy = false;
            }
            CoreEvent::SmartCareContextReady(evaluation) => {
                let lang = self.active_lang();
                self.status_message = if evaluation.should_run {
                    tr_plural_fmt(
                        lang,
                        "gui_p.core.smart_care_ctx_ready",
                        evaluation.low_disk_alerts.len(),
                        &[],
                    )
                } else {
                    let reasons = tr_plural_fmt(
                        lang,
                        "gui_p.core.defer_reasons",
                        evaluation.defer_reasons.len(),
                        &[],
                    );
                    let alerts = tr_plural_fmt(
                        lang,
                        "gui_p.core.low_disk_alerts",
                        evaluation.low_disk_alerts.len(),
                        &[],
                    );
                    tr_fmt(
                        lang,
                        "gui_m.core.smart_care_defer",
                        &[("reasons", &reasons), ("alerts", &alerts)],
                    )
                };
                self.smart_care_context = Some(*evaluation);
                self.busy = false;
            }
            CoreEvent::CleanerMlImported(report) => {
                let lang = self.active_lang();
                let rules = tr_plural_fmt(
                    lang,
                    "gui_p.core.rules_imported",
                    report.imported_rules.len(),
                    &[],
                );
                let warnings = tr_plural_fmt(
                    lang,
                    "gui_p.core.warnings_count",
                    report.warnings.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.cleanerml_imported",
                    &[
                        ("label", &report.source_label),
                        ("rules", &rules),
                        ("warnings", &warnings),
                        ("rejected", &report.rejected_entries.len().to_string()),
                    ],
                );
                let level = if report.rejected_entries.is_empty() {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                self.push_toast(
                    level,
                    tr(lang, "toast.source.rule_linter"),
                    self.status_message.clone(),
                    None,
                );
                self.cleanerml_import_report = Some(*report);
                self.busy = false;
            }
            CoreEvent::CommunityRuleInstalled {
                path,
                rule_id,
                warnings,
                dry_run,
            } => {
                let lang = self.active_lang();
                let state = tr(
                    lang,
                    if dry_run {
                        "gui_m.core.rule_validated_dry"
                    } else {
                        "gui_m.core.rule_installed"
                    },
                );
                let warnings_label =
                    tr_plural_fmt(lang, "gui_p.core.warnings_count", warnings.len(), &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.community_rule_status",
                    &[
                        ("id", &rule_id),
                        ("state", state),
                        ("warnings", &warnings_label),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "rules.community_packs"),
                    self.status_message.clone(),
                    Some(path.display().to_string()),
                );
                self.community_rule_install_outcome = Some((path, rule_id, warnings, dry_run));
                self.busy = false;
            }
            CoreEvent::PackageOwnershipReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.pkg_ownership",
                    &[
                        ("owned", &report.pkg_owned_files.to_string()),
                        (
                            "owned_bytes",
                            &format_bytes_localized(lang, report.pkg_owned_bytes),
                        ),
                        ("unpackaged", &report.unpackaged_files.to_string()),
                        (
                            "unpkg_bytes",
                            &format_bytes_localized(lang, report.unpackaged_bytes),
                        ),
                    ],
                );
                self.package_ownership = Some(*report);
                self.busy = false;
            }
            CoreEvent::CollectorBasketRisksReady(reports) => {
                let matches_modal = matches!(
                    &self.confirm_modal,
                    Some(modal) if matches!(
                        &modal.action,
                        GuiConfirmAction::CleanCollectorBasket { items, .. }
                        | GuiConfirmAction::CleanLargeFiles { items, .. }
                            if items.len() == reports.len()
                                && items.iter().all(|i| reports.iter().any(|r| r.path == i.path))
                    )
                );
                if !matches_modal {
                    return;
                }
                let review = BasketRiskReviewState {
                    scanning: false,
                    reports,
                    acknowledged: false,
                    error: None,
                };
                let has_markers = review.has_nested_project_markers_or_truncated();
                let any_blocked = review.any_hard_blocked();
                if let Some(modal) = &mut self.confirm_modal
                    && matches!(
                        modal.action,
                        GuiConfirmAction::CleanCollectorBasket { .. }
                            | GuiConfirmAction::CleanLargeFiles { .. }
                    )
                {
                    if has_markers {
                        modal.is_danger = true;
                        modal.requires_checkbox = true;
                        modal.danger_acknowledged = false;
                    } else if any_blocked {
                        modal.is_danger = true;
                    }
                }
                self.basket_risk_review = Some(review);
            }
            CoreEvent::ActiveCleanBlockers(report) => {
                if let Some((action, allow_markers)) = self.pending_blocker_check.take() {
                    self.busy = false;
                    if report.groups.is_empty() && report.probe_error.is_none() {
                        self.running_apps_modal = None;
                        self.ready_action_after_blocker_check = Some((action, allow_markers));
                    } else {
                        self.running_apps_modal = Some(GuiRunningAppsModal::from_report(
                            action,
                            allow_markers,
                            report,
                        ));
                    }
                } else if let Some(modal) = &mut self.running_apps_modal {
                    self.busy = false;
                    if report.groups.is_empty() && report.probe_error.is_none() {
                        if let Some(m) = self.running_apps_modal.take() {
                            self.ready_action_after_blocker_check =
                                Some((m.pending_action, m.allow_nested_project_markers));
                        }
                    } else {
                        modal.refresh_report(report);
                    }
                }
            }
            CoreEvent::QuitBlockingProcessesCompleted(quit_report) => {
                if let Some(modal) = &mut self.running_apps_modal {
                    modal.apply_quit_report(quit_report);
                }
            }
            CoreEvent::Error(msg) => {
                self.clear_pending_passwordless_fallback();
                self.clear_pending_elevation_auth();
                if std::mem::take(&mut self.pending_lock_retry_in_flight) {
                    self.pending_lock_retry_command = None;
                }
                if is_blocker_task_error_message(&msg) {
                    self.fail_blocker_inspect(msg.clone());
                }
                if let Some(prompt) = &mut self.elevation_prompt
                    && prompt.submitting
                {
                    prompt.submitting = false;
                    prompt.error = Some(msg.clone());
                }
                if let Some(review) = &mut self.uninstall_review
                    && review.scanning
                {
                    review.scanning = false;
                    review.scan_error = Some(msg.clone());
                }
                self.update_checking = false;
                self.update_applying = false;
                self.update_progress = None;
                self.update_prompt_after_check = false;
                self.update_force_after_check = false;
                self.smart_care_scanning = false;
                self.smart_care_applying = false;
                self.smart_care_auto_prompt_after_scan = false;
                self.clean_safe_auto_prompt_after_scan = false;
                self.disk_drill_scanning_path = None;
                self.disk_rescanning = false;
                self.disk_hook_running = false;
                self.wsl_compacting = false;
                self.recovery.scanning = false;
                self.recovery.imaging = false;
                self.recovery.exporting = false;
                self.mcp_setup_busy = false;
                let detail = Some(format!(
                    "section={:?}\nbackend={:?}",
                    self.section, self.runtime_info.mode
                ));
                let is_daemon_busy = broomie_core::is_daemon_busy_error_message(&msg);
                let entry = self.make_diagnostic(
                    if is_daemon_busy {
                        DiagnosticLevel::Warn
                    } else {
                        DiagnosticLevel::Error
                    },
                    "broomie_gui::core",
                    msg.clone(),
                    detail,
                );
                self.push_diagnostic(entry, true);
                if is_daemon_busy {
                    self.open_daemon_busy_force_update_modal(&msg);
                } else {
                    let lang = self.active_lang();
                    self.status_message = tr_fmt(lang, "gui_m.logs.error_prefix", &[("msg", &msg)]);
                    self.busy = false;
                }
            }
            CoreEvent::TrashEmptied(summary) => {
                self.busy = false;
                let lang = self.active_lang();
                let size_str = format_bytes_localized(lang, summary.bytes_freed);

                let (level, toast_msg) = if summary.dry_run {
                    (
                        GuiToastLevel::Info,
                        tr_plural_fmt(
                            lang,
                            "gui_p.rec.trash_dry_run_toast",
                            summary.items_removed,
                            &[("size", &size_str)],
                        ),
                    )
                } else {
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
                    self.large_files_scanned_min_age = None;
                    self.recovery_trash_reload_needed = true;
                    self.tray_analytics_dirty = true;
                    self.recovery.loaded_once = false;
                    self.recovery.trash_permission_notices = summary.permission_notices.clone();
                    if summary.failed_count == 0 {
                        self.recovery.trash_items.clear();
                        self.recovery.rebuild_trash_cache(&self.search_query);
                        self.recovery.selected_trash_ids.clear();
                        self.recovery.audit_undo_sessions.clear();
                        self.post_clean_trash_pending_bytes = 0;
                        if summary.items_removed == 0 && summary.bytes_freed == 0 {
                            (
                                GuiToastLevel::Info,
                                broomie_i18n::tr(lang, "recovery.trash.empty_already").to_string(),
                            )
                        } else {
                            (
                                GuiToastLevel::Success,
                                tr_plural_fmt(
                                    lang,
                                    "gui_p.rec.trash_emptied_toast",
                                    summary.items_removed,
                                    &[("size", &size_str)],
                                ),
                            )
                        }
                    } else if summary.items_removed > 0 {
                        self.post_clean_trash_pending_bytes = self
                            .post_clean_trash_pending_bytes
                            .saturating_sub(summary.bytes_freed);
                        let failures =
                            tr_plural_fmt(lang, "gui_p.failures", summary.failed_count, &[]);
                        (
                            GuiToastLevel::Warn,
                            tr_plural_fmt(
                                lang,
                                "gui_p.rec.trash_partial_toast",
                                summary.items_removed,
                                &[("size", &size_str), ("failures", &failures)],
                            ),
                        )
                    } else {
                        (
                            GuiToastLevel::Error,
                            tr_plural_fmt(
                                lang,
                                "gui_p.rec.trash_failed_toast",
                                summary.failed_count,
                                &[],
                            ),
                        )
                    }
                };
                self.recovery.last_empty_trash_summary = Some(summary);
                if self
                    .recovery
                    .last_empty_trash_summary
                    .as_ref()
                    .is_some_and(|s| !s.dry_run && s.failed_count == 0)
                {
                    self.pending_lock_retry_command = None;
                    self.pending_lock_retry_in_flight = false;
                }
                self.status_message = toast_msg.clone();
                self.push_toast(
                    level,
                    broomie_i18n::tr(lang, "recovery.trash.empty_btn"),
                    toast_msg,
                    None,
                );
            }
            CoreEvent::AgentUsageReady(report) => {
                self.status_message = format!(
                    "{}: ${:.2} ({:.1}%)",
                    tr(self.active_lang(), "agent_usage.title"),
                    report.totals.estimated_usd,
                    report.totals.prompt_cache_hit_ratio_pct
                );
                self.agent_usage = Some(report);
                self.busy = false;
            }
            CoreEvent::McpSecurityAuditReady(report) => {
                let lang = self.active_lang();
                let servers =
                    tr_plural_fmt(lang, "gui_p.core.servers_count", report.servers.len(), &[]);
                let findings = tr_plural_fmt(
                    lang,
                    "gui_p.core.findings_count",
                    report.findings.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.mcp_sec_summary",
                    &[
                        ("title", tr(lang, "mcp_sec.title")),
                        ("servers", &servers),
                        ("findings", &findings),
                    ],
                );
                self.mcp_security = Some(report);
                self.reset_list_page(GuiListKind::AgentsMcpServers);
                self.reset_list_page(GuiListKind::AgentsMcpFindings);
                self.reset_list_page(GuiListKind::AgentsMcpToxicFlows);
                self.busy = false;
            }
            CoreEvent::McpBaselineUpdated { server_id, pinned } => {
                let lang = self.active_lang();
                if let Some(report) = self.mcp_security.as_mut()
                    && let Some(server) =
                        report.servers.iter_mut().find(|s| s.server_id == server_id)
                {
                    server.baseline_status = if pinned {
                        broomie_core::analyzer::McpBaselineStatus::PinnedMatch
                    } else {
                        broomie_core::analyzer::McpBaselineStatus::Unpinned
                    };
                }
                self.status_message = format!(
                    "{}: {server_id}",
                    tr(
                        lang,
                        if pinned {
                            "mcp_sec.baseline_pinned"
                        } else {
                            "mcp_sec.baseline_unpinned"
                        }
                    )
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "mcp_sec.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::McpClientTargetsReady(targets) => {
                self.mcp_client_targets = targets;
                self.mcp_client_targets_loaded = true;
                self.mcp_setup_busy = false;
            }
            CoreEvent::McpClientConfigsInstalled(report) => {
                let lang = self.active_lang();
                self.mcp_setup_busy = false;
                if !report.dry_run {
                    for target_report in &report.targets {
                        if let Some(existing) = self
                            .mcp_client_targets
                            .iter_mut()
                            .find(|t| t.target_id == target_report.target_id)
                        {
                            match target_report.outcome {
                                broomie_core::McpInstallOutcome::Installed
                                | broomie_core::McpInstallOutcome::Updated
                                | broomie_core::McpInstallOutcome::AlreadyUpToDate => {
                                    existing.broomie_configured = true;
                                    existing.config_exists = true;
                                    existing.configured_profile =
                                        Some(target_report.profile.clone());
                                }
                                broomie_core::McpInstallOutcome::Uninstalled
                                | broomie_core::McpInstallOutcome::NotConfigured => {
                                    existing.broomie_configured = false;
                                    existing.configured_profile = None;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                let mode_tag = if report.dry_run {
                    "[dry-run] "
                } else if report.uninstall {
                    "[uninstall] "
                } else {
                    ""
                };
                let msg = tr_fmt(
                    lang,
                    "mcp_setup.cli_header",
                    &[
                        ("mode_tag", mode_tag),
                        ("profile", &report.profile),
                        ("command", &report.command),
                    ],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    if report.dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "mcp_setup.title"),
                    msg,
                    None,
                );
                self.last_mcp_install_report = Some(report);
            }
            CoreEvent::McpSecretMigrated(result) => {
                let lang = self.active_lang();
                let level = if result.dry_run {
                    GuiToastLevel::Info
                } else {
                    GuiToastLevel::Success
                };
                self.status_message = format!(
                    "{}: {} ({})",
                    tr(lang, "mcp_sec.keychain_migrated_status"),
                    result.env_var,
                    result.keychain_service
                );
                self.push_toast(
                    level,
                    tr(lang, "mcp_sec.title"),
                    self.status_message.clone(),
                    Some(format!(
                        "{} {}",
                        result.rewritten_command,
                        result.rewritten_args.join(" ")
                    )),
                );
                self.last_mcp_secret_migration = Some(result);
                self.busy = false;
            }
            CoreEvent::McpFirewallReady(report) => {
                self.mcp_firewall = Some(report);
                self.busy = false;
            }
            CoreEvent::AgentFlightSessionsReady(sessions) => {
                self.flight_sessions = sessions;
                self.busy = false;
            }
            CoreEvent::AgentFlightSessionUpdated(summary) => {
                if let Some(existing) = self
                    .flight_sessions
                    .iter_mut()
                    .find(|s| s.session_id == summary.session_id)
                {
                    *existing = *summary;
                } else {
                    self.flight_sessions.insert(0, *summary);
                }
                self.busy = false;
            }
            CoreEvent::AgentFlightRewound(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.agents.flight_rewind_done",
                    report.restored_count,
                    &[("id", &report.session_id)],
                );
                self.push_toast(
                    if report.dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "flight.title"),
                    self.status_message.clone(),
                    (!report.notes.is_empty()).then(|| report.notes.join("\n")),
                );
                self.last_flight_rewind = Some(report);
                self.busy = false;
            }
            CoreEvent::WorktreeReflinkDedupeCompleted(report) => {
                let lang = self.active_lang();
                let bytes_str = format_bytes_localized(lang, report.total_reclaimed_bytes);
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.dev.worktree_dedupe_done",
                    report.files_deduplicated,
                    &[("bytes", &bytes_str)],
                );
                self.push_toast(
                    if report.dry_run {
                        GuiToastLevel::Info
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "worktree.title"),
                    self.status_message.clone(),
                    (!report.warnings.is_empty()).then(|| report.warnings.join("\n")),
                );
                self.last_worktree_reflink_report = Some(report);
                self.busy = false;
            }
            CoreEvent::SignedCleanupProposalReady(proposal) => {
                self.proposal_uri_draft = proposal.uri.clone();
                #[cfg(feature = "rune-ui")]
                {
                    self.v14_edits.proposal_uri.text = self.proposal_uri_draft.clone();
                }
                self.signed_proposals
                    .retain(|p| p.proposal_hash != proposal.proposal_hash);
                self.signed_proposals.insert(0, *proposal);
                self.status_message = self.proposal_uri_draft.clone();
                self.busy = false;
            }
            CoreEvent::SignedCleanupProposalVerified(inspection) => {
                let lang = self.active_lang();
                self.proposal_uri_draft = inspection.proposal.uri.clone();
                #[cfg(feature = "rune-ui")]
                {
                    self.v14_edits.proposal_uri.text = self.proposal_uri_draft.clone();
                }
                self.status_message = format!(
                    "{}: {} ({})",
                    tr(lang, "proposal.title"),
                    inspection.proposal.uri,
                    format_proposal_verify_status_localized(lang, inspection.status)
                );
                self.verified_proposal = Some(inspection);
                self.busy = false;
            }
            CoreEvent::SignedCleanupProposalApplied(summary) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.proposal_applied",
                    summary.succeeded_count,
                    &[
                        ("title", tr(lang, "proposal.status_applied")),
                        ("bytes", &format_bytes_localized(lang, summary.freed_bytes)),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "proposal.title"),
                    self.status_message.clone(),
                    None,
                );
                self.clean_summary = Some(*summary);
                self.busy = false;
            }
            CoreEvent::CausalForensicsReady(graph) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.causal_spikes",
                    graph.spikes.len(),
                    &[("title", tr(lang, "forensics.title"))],
                );
                self.causal_forensics = Some(graph);
                self.busy = false;
            }
            CoreEvent::HelperStatusReady(status) => {
                self.config.helper_opt_in_enabled = status.opt_in_enabled;
                self.settings_draft.helper_opt_in_enabled = status.opt_in_enabled;
                self.helper_status = Some(status);
                self.busy = false;
            }
            CoreEvent::FileLocksReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.lock_holders",
                    report.holders.len(),
                    &[("title", tr(lang, "locks.title"))],
                );
                self.file_lock_report = Some(report);
                self.busy = false;
            }
            CoreEvent::FileLocksDetectedForFailure {
                failed_operation,
                target_paths,
                lock_report,
            } => {
                let lang = self.active_lang();
                self.file_lock_report = Some(lock_report.clone());
                if lock_report.holders.is_empty() {
                    self.pending_lock_retry_command = None;
                    self.pending_lock_retry_in_flight = false;
                    let detail_key = if lock_report.partial_permission_warning.is_some() {
                        "locks.partial_permission_warn"
                    } else {
                        "locks.no_locks_found"
                    };
                    let msg = if failed_operation.is_empty() {
                        tr(lang, detail_key).to_string()
                    } else {
                        format!("{failed_operation}: {}", tr(lang, detail_key))
                    };
                    self.status_message = msg.clone();
                    self.push_toast(GuiToastLevel::Warn, tr(lang, "locks.title"), msg, None);
                } else {
                    self.confirm_modal = Some(build_auto_locksmith_confirm_modal(
                        lang,
                        failed_operation,
                        target_paths,
                        *lock_report,
                    ));
                }
                self.busy = false;
            }
            CoreEvent::AggregatedAppsReady(groups) => {
                self.aggregated_apps = groups;
                self.busy = false;
            }
            CoreEvent::TriggerRulesReady(rules) => {
                self.trigger_rules = rules;
                self.busy = false;
            }
            CoreEvent::TriggersEvaluated(alerts) => {
                self.trigger_alerts = alerts;
                self.busy = false;
            }
            CoreEvent::AppSleepUpdated(rec) => {
                let lang = self.active_lang();
                let rec = *rec;
                if let Some(existing) = self
                    .app_sleep_states
                    .iter_mut()
                    .find(|s| s.app_id == rec.app_id)
                {
                    *existing = rec.clone();
                } else {
                    self.app_sleep_states.insert(0, rec.clone());
                }
                let state_label = match rec.state.as_str() {
                    "sleeping" => tr(lang, "sleep.status_sleeping"),
                    "woken" | "awake" => tr(lang, "sleep.status_awake"),
                    other => other,
                };
                self.status_message = format!(
                    "{}: {} ({state_label})",
                    tr(lang, "sleep.title"),
                    rec.display_name,
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "sleep.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::AppSleepStatesReady(states) => {
                self.app_sleep_states = states;
                self.busy = false;
            }
            CoreEvent::AppSleepRestoreAllReady(report) => {
                let lang = self.active_lang();
                for rec in &report.restored_apps {
                    if let Some(existing) = self
                        .app_sleep_states
                        .iter_mut()
                        .find(|s| s.app_id == rec.app_id)
                    {
                        *existing = rec.clone();
                    }
                }
                let msg = format!(
                    "{}: {} apps · {} units",
                    tr(lang, "sleep.restore_all_btn"),
                    report.restored_apps.len(),
                    report.restored_units.len()
                );
                self.status_message = msg.clone();
                self.push_toast(GuiToastLevel::Success, tr(lang, "sleep.title"), msg, None);
                self.busy = false;
            }
            CoreEvent::ProBalancePassReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.opt.probalance_active",
                    report.outcomes.len(),
                    &[],
                );
                self.probalance_last_report = Some(report);
                self.busy = false;
            }
            CoreEvent::NetworkTimelineReady(report) => {
                self.net_tm_bucket_idx = report.buckets.len().checked_sub(1);
                self.network_timeline = Some(report);
                self.busy = false;
            }
            CoreEvent::NetworkAnomaliesReady(alerts) => {
                self.network_anomalies = alerts;
                self.busy = false;
            }
            CoreEvent::NetworkPcapExported {
                out_path,
                packet_count,
                bytes_written,
            } => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.monitor.pcap_exported",
                    packet_count,
                    &[
                        ("bytes", &format_bytes_localized(lang, bytes_written)),
                        ("path", &out_path.display().to_string()),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "pcap.title"),
                    self.status_message.clone(),
                    None,
                );
                self.last_pcap_export = Some(Box::new((out_path, packet_count, bytes_written)));
                self.busy = false;
            }
            CoreEvent::NetworkPcapInspected(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.monitor.pcap_inspected",
                    report.packet_count,
                    &[("path", &report.magic)],
                );
                self.last_pcap_inspect = Some(report);
                self.busy = false;
            }
            CoreEvent::Winapp2ImportReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.cleaner.winapp2_installed",
                    report.imported_rules.len(),
                    &[("sha256", &report.sha256)],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "winapp2.title"),
                    self.status_message.clone(),
                    (!report.warnings.is_empty()).then(|| report.warnings.join("\n")),
                );
                self.winapp2_import_report = Some(report);
                self.busy = false;
            }
            CoreEvent::EntityExplained(explanation) => {
                self.status_message = format!("{}: {}", explanation.title, explanation.summary);
                self.last_explanation = Some(explanation);
                self.busy = false;
            }
            CoreEvent::WindowTargetPicked(picked) => {
                let lang = self.active_lang();
                let picked = *picked;
                if let Some(ref target) = picked {
                    let msg = tr_fmt(
                        lang,
                        "uninstaller.hunter_result",
                        &[
                            ("name", &target.process_name),
                            ("pid", &target.pid.to_string()),
                        ],
                    );
                    self.status_message = msg.clone();
                    self.apps_search_query = target
                        .app_identifier
                        .clone()
                        .unwrap_or_else(|| target.process_name.clone());
                    self.rebuild_apps_cache();
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "uninstaller.hunter_btn"),
                        msg,
                        target.window_title.clone(),
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Warn,
                        tr(lang, "uninstaller.hunter_btn"),
                        tr(lang, "uninstaller.hunter_unavailable"),
                        None,
                    );
                }
                self.last_picked_window = picked.map(Box::new);
                self.busy = false;
            }
            CoreEvent::BatchUninstallCompleted(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.batch_uninstall_done",
                    &[
                        ("title", tr(lang, "uninstaller.batch_title")),
                        ("ok", &report.succeeded_count.to_string()),
                        ("failed", &report.failed_count.to_string()),
                        ("manual", &report.manual_required_count.to_string()),
                    ],
                );
                self.push_toast(
                    if report.failed_count > 0 {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "uninstaller.batch_title"),
                    self.status_message.clone(),
                    None,
                );
                if !report.dry_run {
                    self.batch_uninstall_queue.clear();
                }
                self.last_batch_uninstall = Some(report);
                self.busy = false;
            }
            CoreEvent::FilenameSanitizeReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.title_candidates",
                    report.candidates.len(),
                    &[("title", tr(lang, "hygiene.sanitizer_title"))],
                );
                self.filename_sanitize_report = Some(report);
                self.busy = false;
            }
            CoreEvent::FilenameSanitizeApplied(res) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.filename_sanitize_applied",
                    &[
                        ("title", tr(lang, "hygiene.sanitizer_title")),
                        ("renamed", &res.renamed_count.to_string()),
                        ("skipped", &res.skipped_collision_count.to_string()),
                    ],
                );
                self.push_toast(
                    if res.failed_count > 0 {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "hygiene.sanitizer_title"),
                    self.status_message.clone(),
                    None,
                );
                self.last_filename_sanitize = Some(res);
                self.busy = false;
            }
            CoreEvent::MediaElfHygieneReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.cleaner.elf_savings",
                    report.elf.non_stripped_binaries.len(),
                    &[(
                        "bytes",
                        &format_bytes_localized(lang, report.elf.total_strippable_bytes),
                    )],
                );
                self.media_elf_hygiene = Some(report);
                self.busy = false;
            }
            CoreEvent::WipeFreeSpaceCompleted(report) => {
                let lang = self.active_lang();
                let msg = if report.aborted_or_cancelled {
                    tr(lang, "cleaner.wipe_free_cancelled").to_string()
                } else {
                    tr_fmt(
                        lang,
                        "cleaner.wipe_free_done",
                        &[("bytes", &format_bytes_localized(lang, report.bytes_written))],
                    )
                };
                self.status_message = msg.clone();
                self.push_toast(
                    if report.aborted_or_cancelled {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "cleaner.wipe_free_title"),
                    msg,
                    report.ssd_wear_warning.clone(),
                );
                self.last_wipe_free_report = Some(report);
                self.busy = false;
            }
            CoreEvent::PupScanReady(report) => {
                let lang = self.active_lang();
                let scanned = tr_plural_fmt(
                    lang,
                    "gui_p.items",
                    usize::try_from(report.scanned_files).unwrap_or(usize::MAX),
                    &[],
                );
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.cleaner.pup_results",
                    report.findings.len(),
                    &[("scanned", &scanned)],
                );
                self.pup_scan_report = Some(report);
                self.busy = false;
            }
            CoreEvent::QuarantineUpdated(rec) => {
                let lang = self.active_lang();
                let rec = *rec;
                self.quarantine_entries.retain(|e| e.id != rec.id);
                self.quarantine_entries.insert(0, rec.clone());
                self.status_message =
                    format!("{}: {}", tr(lang, "quarantine.title"), rec.original_path);
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "quarantine.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::QuarantineEntriesReady(entries) => {
                self.quarantine_entries = entries;
                self.busy = false;
            }
            CoreEvent::QuarantineRestored(outcome) => {
                let lang = self.active_lang();
                let entry_id = outcome.entry_id.clone();
                if !outcome.dry_run
                    && let Some(entry) = self
                        .quarantine_entries
                        .iter_mut()
                        .find(|e| e.id == entry_id)
                {
                    entry.status = "restored".to_string();
                }
                self.status_message = format!(
                    "{}: {} ({})",
                    tr(lang, "quarantine.restore_btn"),
                    outcome.destination.display(),
                    format_bytes_localized(lang, outcome.bytes_written)
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "quarantine.title"),
                    self.status_message.clone(),
                    None,
                );
                self.last_quarantine_restore = Some(outcome);
                self.busy = false;
            }
            CoreEvent::QuarantinePurged { entry_id } => {
                let lang = self.active_lang();
                self.quarantine_entries.retain(|e| e.id != entry_id);
                self.status_message = format!("{}: {entry_id}", tr(lang, "quarantine.purge_btn"));
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "quarantine.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::MachineBundleVerified(diff) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.bundle_drift",
                    &[
                        ("added", &diff.added.len().to_string()),
                        ("removed", &diff.removed.len().to_string()),
                        ("changed", &diff.changed.len().to_string()),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "upgrade.bundle_diff"),
                    self.status_message.clone(),
                    None,
                );
                self.last_bundle_diff = Some(diff);
                self.busy = false;
            }
            CoreEvent::DatasetStatusReady(entries) => {
                self.dataset_statuses = entries;
                self.busy = false;
            }
            other => {
                self.apply_v14_event(other);
            }
        }
    }

    #[inline(never)]
    fn apply_v14_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::EncryptedVolumeUnlocked { session_id, info } => {
                let lang = self.active_lang();
                let kind_s = format_encrypted_container_kind(lang, info.container_kind);
                let msg = tr_fmt(
                    lang,
                    "unlock.unlocked_status",
                    &[("kind", kind_s), ("id", &session_id)],
                );
                self.recovery.active_unlocked_session_id = Some(session_id);
                self.recovery.unlocked_volume_info = Some(info);
                self.recovery.clear_unlock_secret();
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "unlock.title"),
                    msg,
                    Some(tr(lang, "unlock.zero_disk_note").to_string()),
                );
                self.busy = false;
            }
            CoreEvent::UnlockedVolumeClosed { session_id } => {
                let lang = self.active_lang();
                if self.recovery.active_unlocked_session_id.as_deref() == Some(session_id.as_str())
                {
                    self.recovery.active_unlocked_session_id = None;
                    self.recovery.unlocked_volume_info = None;
                }
                self.recovery.clear_unlock_secret();
                self.status_message = format!("{}: {session_id}", tr(lang, "unlock.close_btn"));
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "unlock.title"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::DdrescueDomainMapfileReady {
                output_mapfile_path,
                range_count,
                domain_bytes,
                total_bytes,
            } => {
                let lang = self.active_lang();
                self.recovery.ddrescue_domain_mapfile_enabled = true;
                self.recovery.ddrescue_domain_mapfile_path = Some(output_mapfile_path.clone());
                self.recovery.last_domain_mapfile_report = Some(Box::new((
                    output_mapfile_path.clone(),
                    range_count,
                    domain_bytes,
                    total_bytes,
                )));
                self.status_message = format!(
                    "{}: {} ({} / {})",
                    tr(lang, "ddrescue.domain_map_path"),
                    output_mapfile_path.display(),
                    format_bytes_localized(lang, domain_bytes),
                    format_bytes_localized(lang, total_bytes),
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "ddrescue.domain_map_path"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::DdrescueFillModeCompleted(rep) => {
                let lang = self.active_lang();
                let msg = tr_plural_fmt(
                    lang,
                    "gui_p.rec.ddrescue_fill_done",
                    rep.bad_ranges_filled,
                    &[],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "ddrescue.fill_mode_label"),
                    msg,
                    Some(rep.image_path.display().to_string()),
                );
                self.recovery.last_fill_mode_report = Some(rep);
                self.busy = false;
            }
            CoreEvent::DdrescueBadSectorImpactReady(reports) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.title_files",
                    reports.len(),
                    &[("title", tr(lang, "ddrescue.corruption_impact_btn"))],
                );
                self.recovery.bad_sector_impact_reports = reports;
                self.busy = false;
            }
            CoreEvent::RecoveryMacbTimelineReady {
                report,
                mactime_csv,
            } => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "forensics.macb_cluster",
                    &[("count", &report.clusters.len().to_string())],
                );
                self.recovery.macb_timeline = Some(report);
                self.recovery.macb_csv = Some(mactime_csv);
                self.busy = false;
            }
            CoreEvent::UnallocatedKeywordSearchReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.rec.keyword_hits",
                    report.hits.len(),
                    &[(
                        "bytes",
                        &format_bytes_localized(lang, report.bytes_searched),
                    )],
                );
                self.recovery.keyword_search_report = Some(report);
                self.busy = false;
            }
            CoreEvent::SnapperDiffReady(report) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: +{} / -{} / ~{}",
                    tr(lang, "snapper.title"),
                    report.created_count,
                    report.deleted_count,
                    report.modified_count
                );
                self.recovery.snapper_diff_report = Some(report);
                self.busy = false;
            }
            CoreEvent::SnapperRollbackCompleted(res) => {
                let lang = self.active_lang();
                self.status_message = if res.dry_run {
                    tr_fmt(
                        lang,
                        "snapper.dry_run_preview",
                        &[("cmd", &res.command_preview)],
                    )
                } else {
                    format!(
                        "{} #{}: {}",
                        tr(lang, "snapper.rollback_btn"),
                        res.snapshot_id,
                        res.detail
                    )
                };
                self.push_toast(
                    if res.succeeded {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    tr(lang, "snapper.rollback_btn"),
                    self.status_message.clone(),
                    Some(res.command_preview.clone()),
                );
                self.recovery.snapper_rollback_result = Some(res);
                self.busy = false;
            }
            CoreEvent::ExternalCarvingRulesReloaded { count } => {
                let lang = self.active_lang();
                self.recovery.external_carving_rule_count = count;
                self.status_message = tr_plural_fmt(lang, "gui_p.rec.custom_rules", count, &[]);
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "carver_rules.external_rules_loaded"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::SmartStoryAndBenchmarkReady { stories, benchmark } => {
                let lang = self.active_lang();
                self.smart_stories = stories;
                self.ssd_benchmark_report = benchmark.map(Box::new);
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.title_drives",
                    self.smart_stories.len(),
                    &[("title", tr(lang, "smart_story.title"))],
                );
                self.busy = false;
            }
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            } => {
                let lang = self.active_lang();
                let grade_s = match new_grade {
                    SmartHealthGrade::Healthy => tr(lang, "smart.healthy"),
                    SmartHealthGrade::Warning => tr(lang, "smart.warning"),
                    SmartHealthGrade::Failing => tr(lang, "smart.failing"),
                    SmartHealthGrade::Unknown => tr(lang, "monitor.smart_unknown"),
                };
                let msg = tr_fmt(
                    lang,
                    "evac.alert_banner",
                    &[("device", &device_id), ("grade", grade_s)],
                );
                self.recovery.smart_transition_alert = Some(Box::new((
                    device_id.clone(),
                    previous_grade,
                    new_grade,
                    reasons.clone(),
                )));
                self.recovery.evacuation_wizard_open = true;
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Error,
                    tr(lang, "evac.wizard_title"),
                    msg,
                    (!reasons.is_empty()).then(|| reasons.join("; ")),
                );
            }
            CoreEvent::RmaDiagnosticBundleExported {
                out_path,
                device_count,
            } => {
                let lang = self.active_lang();
                let path_s = out_path.display().to_string();
                let msg = tr_fmt(lang, "rma.export_done", &[("path", &path_s)]);
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "rma.export_btn"),
                    msg,
                    None,
                );
                self.last_rma_bundle = Some(Box::new((out_path, device_count)));
                self.busy = false;
            }
            CoreEvent::EmergencyEvacuationPlanReady(plan) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.title_items_bytes",
                    plan.items.len(),
                    &[
                        ("title", tr(lang, "evac.wizard_title")),
                        ("bytes", &format_bytes_localized(lang, plan.total_bytes)),
                    ],
                );
                self.recovery.evacuation_wizard_open = true;
                self.recovery.evacuation_plan = Some(plan);
                self.busy = false;
            }
            CoreEvent::EmergencyEvacuationCompleted(summary) => {
                let lang = self.active_lang();
                let msg = tr_plural_fmt(
                    lang,
                    "gui_p.rec.evac_done",
                    summary.files_copied,
                    &[
                        ("bytes", &format_bytes_localized(lang, summary.bytes_copied)),
                        ("dest", &summary.dest_dir.display().to_string()),
                    ],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    if summary.files_failed > 0 {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "evac.wizard_title"),
                    msg,
                    None,
                );
                self.recovery.evacuation_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::AcrVideoStitchCompleted(report) => {
                let lang = self.active_lang();
                let streams = tr_plural_fmt(
                    lang,
                    "gui_p.rec.acr_output_files",
                    report.output_files.len(),
                    &[],
                );
                let msg = tr_plural_fmt(
                    lang,
                    "gui_p.rec.acr_gops_stitched",
                    report.gop_clusters_linked,
                    &[("streams", &streams)],
                );
                self.status_message = msg.clone();
                self.push_toast(GuiToastLevel::Success, tr(lang, "acr.title"), msg, None);
                self.recovery.acr_stitch_report = Some(report);
                self.busy = false;
            }
            CoreEvent::VirtualRaidReady {
                session_id,
                inspection,
            } => {
                let lang = self.active_lang();
                self.recovery.raid_session_id = Some(session_id.clone());
                self.status_message = if inspection.degraded {
                    tr_fmt(
                        lang,
                        "raid.degraded_badge",
                        &[(
                            "missing",
                            &inspection.missing_member_slots.len().to_string(),
                        )],
                    )
                } else {
                    format!(
                        "{}: {} ({})",
                        tr(lang, "raid.title"),
                        format_virtual_raid_level(inspection.level),
                        format_bytes_localized(lang, inspection.logical_size_bytes)
                    )
                };
                self.push_toast(
                    if inspection.reconstructable {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    tr(lang, "raid.title"),
                    self.status_message.clone(),
                    None,
                );
                self.recovery.raid_inspection = Some(inspection);
                self.busy = false;
            }
            CoreEvent::RemoteDiskSshReady(report) => {
                let lang = self.active_lang();
                let entries = tr_plural_fmt(
                    lang,
                    "gui_p.core.entries_count",
                    usize::try_from(report.entry_count).unwrap_or(usize::MAX),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.remote_ssh_ready",
                    &[
                        ("title", tr(lang, "homelab.ssh_scan_btn")),
                        ("host", &report.target.host),
                        ("entries", &entries),
                    ],
                );
                self.remote_ssh_report = Some(report);
                self.busy = false;
            }
            CoreEvent::RcloneDiskScanReady(report) => {
                let lang = self.active_lang();
                let tree = Arc::new(report.tree.clone());
                let extras = Arc::new(report.extras.clone());
                self.disk_root = PathBuf::from(&report.target_uri);
                self.disk_breadcrumb.clear();
                self.treemap_hovered_path = None;
                self.disk_selected_path = None;
                self.disk_children_page = 0;
                self.disk_flat_files_page = 0;
                self.disk_is_remote_readonly = true;
                self.disk_btrfs_compsize = None;
                self.disk_tree = Some(tree);
                self.disk_tree_extras = Some(extras);
                self.disk_rclone_report = Some(report);
                self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                self.refresh_space_lens_filter();
                self.mark_section_loaded(GuiSection::Disk);
                self.status_message = tr_fmt(
                    lang,
                    "gui.disk.rclone_scan_ready",
                    &[("target", &self.disk_root.display().to_string())],
                );
                self.busy = false;
            }
            CoreEvent::RemoteUpgradePlanReady(plan) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.title_hosts",
                    plan.hosts.len(),
                    &[("title", tr(lang, "homelab.remote_upgrade_title"))],
                );
                self.remote_upgrade_plan = Some(plan);
                self.busy = false;
            }
            CoreEvent::RemoteUpgradeApplied(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.remote_upgrade_done",
                    &[
                        ("title", tr(lang, "homelab.remote_upgrade_title")),
                        ("succeeded", &report.succeeded_hosts.to_string()),
                        ("failed", &report.failed_hosts.to_string()),
                    ],
                );
                self.push_toast(
                    if report.failed_hosts > 0 {
                        GuiToastLevel::Warn
                    } else {
                        GuiToastLevel::Success
                    },
                    tr(lang, "homelab.remote_upgrade_title"),
                    self.status_message.clone(),
                    None,
                );
                self.remote_upgrade_report = Some(report);
                self.busy = false;
            }
            CoreEvent::EcmpTracerouteReady(report) => {
                let lang = self.active_lang();
                let msg = tr_plural_fmt(
                    lang,
                    "gui_p.monitor.ecmp_paths",
                    report.distinct_path_count,
                    &[],
                );
                self.status_message = msg;
                self.ecmp_report = Some(report);
                self.busy = false;
            }
            CoreEvent::PrometheusMetricsReady { metrics_text } => {
                let lang = self.active_lang();
                self.status_message = tr(lang, "prometheus.title").to_string();
                self.prometheus_metrics_text = Some(metrics_text);
                self.busy = false;
            }
            CoreEvent::OtlpPushCompleted(report) => {
                let lang = self.active_lang();
                self.status_message = report.message.clone();
                self.push_toast(
                    if report.succeeded {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    tr(lang, "otlp.card_title"),
                    report.message.clone(),
                    (!report.endpoint.is_empty()).then(|| report.endpoint.clone()),
                );
                self.otlp_last_push = Some(report);
                self.busy = false;
            }
            CoreEvent::AlertSinksTested { results, tested_at } => {
                let lang = self.active_lang();
                let ok_count = results.iter().filter(|r| r.succeeded).count();
                let total = results.len();
                let msg = tr_fmt(
                    lang,
                    "alert_sinks.tested_status",
                    &[("ok", &ok_count.to_string()), ("total", &total.to_string())],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    if total > 0 && ok_count == total {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    tr(lang, "alert_sinks.title"),
                    msg,
                    None,
                );
                self.alert_sink_tests = Some((results, tested_at));
                self.busy = false;
            }
            CoreEvent::NetworkContextReady(ctx) => {
                let should_update_ip = match (ctx.public_ip_updated_at, self.public_ip_updated_at) {
                    (Some(ctx_ts), Some(cur_ts)) => ctx_ts > cur_ts,
                    (Some(_), None) => true,
                    (None, None) => ctx.public_ip.is_some(),
                    (None, Some(_)) => false,
                };
                if should_update_ip {
                    self.public_ip = ctx.public_ip.clone();
                    self.public_ip_updated_at = ctx.public_ip_updated_at;
                }
                self.network_context = Some(ctx);
            }
            CoreEvent::PublicIpReady { ip, sampled_at } => {
                if self
                    .public_ip_updated_at
                    .is_none_or(|cur| sampled_at >= cur)
                {
                    self.public_ip = ip;
                    self.public_ip_updated_at = Some(sampled_at);
                    self.public_ip_refreshing = false;
                }
            }
            CoreEvent::NetworkUsageUpdated(snap) => {
                self.network_usage = Some(snap);
            }
            CoreEvent::NetworkUsageExported { path, format } => {
                let lang = self.active_lang();
                let msg = format!("{} -> {}", format.label(), path.display());
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "menubar.net.usage_title"),
                    msg,
                    Some(path.display().to_string()),
                );
            }
            CoreEvent::SleepBlockersReady(blockers) => {
                self.sleep_blockers = blockers;
                self.sleep_blockers_loaded = true;
                self.busy = false;
            }
            CoreEvent::SocketInspectionReady(snap) => {
                self.socket_inspection = Some(snap);
                self.rebuild_process_cache();
                self.busy = false;
            }
            CoreEvent::BootProfileDeltasReady(deltas) => {
                self.boot_profile_deltas = deltas;
            }
            CoreEvent::BootProfileCsvExported {
                path,
                bytes_written,
            } => {
                let lang = self.active_lang();
                self.busy = false;
                let size_str = format_bytes_localized(lang, bytes_written);
                let path_str = path.display().to_string();
                let msg = tr_fmt(
                    lang,
                    "telemetry.boot.csv_exported",
                    &[("size", &size_str), ("path", &path_str)],
                );
                self.last_boot_csv_export = Some((path, bytes_written));
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "telemetry.boot.export_csv"),
                    msg,
                    None,
                );
            }
            CoreEvent::AutomationEventRecorded(ev) => {
                let is_dup = self.automation_timeline.iter().any(|existing| {
                    existing.kind == ev.kind
                        && existing.title == ev.title
                        && (existing.timestamp - ev.timestamp).num_seconds().abs() <= 2
                });
                if !is_dup {
                    while self.automation_timeline.len() >= MAX_AUTOMATION_TIMELINE_LEN {
                        self.automation_timeline.pop_front();
                    }
                    self.automation_timeline.push_back(ev);
                }
            }
            CoreEvent::NsrlKnownGoodFiltered(report) => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.rec.nsrl_skipped",
                    report.skipped_known_good,
                    &[],
                );
                self.recovery.nsrl_filter_report = Some(report);
            }
            CoreEvent::PolicyEnvelopesListed(report) => {
                let lang = self.active_lang();
                let mode_str = tr(
                    lang,
                    if report.active_autonomous_enabled {
                        "gui_m.envelope.mode_autonomous"
                    } else {
                        "gui_m.envelope.mode_propose_only"
                    },
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.envelope.listed_status",
                    &[
                        ("count", &report.envelopes.len().to_string()),
                        ("mode", mode_str),
                    ],
                );
                self.policy_envelopes = Some(report);
                self.busy = false;
            }
            CoreEvent::PolicyEnvelopeDryRunReady(report) => {
                let lang = self.active_lang();
                let remaining = format_bytes_localized(lang, report.remaining_budget_bytes);
                let msg = tr_fmt(
                    lang,
                    "gui_m.envelope.dry_run_status",
                    &[
                        ("id", &report.envelope_id),
                        ("eligible", &report.eligible_count.to_string()),
                        ("candidates", &report.candidate_count.to_string()),
                        ("remaining", &remaining),
                    ],
                );
                self.status_message = msg.clone();
                self.push_toast(
                    if report.all_invariants_passed {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Warn
                    },
                    tr(lang, "gui_m.envelope.title"),
                    msg,
                    None,
                );
                self.last_policy_envelope_eval = Some(report);
                self.busy = false;
            }
            CoreEvent::PolicyEnvelopeRevoked { envelope_id } => {
                let lang = self.active_lang();
                let msg = tr_fmt(
                    lang,
                    "gui_m.envelope.revoked_status",
                    &[("id", &envelope_id)],
                );
                self.status_message = msg.clone();
                if let Some(list) = &mut self.policy_envelopes {
                    for env in &mut list.envelopes {
                        if env.envelope_id == envelope_id {
                            env.revoked = true;
                            env.status = broomie_core::PolicyEnvelopeStatus::Revoked;
                        }
                    }
                    list.active_autonomous_enabled = list
                        .envelopes
                        .iter()
                        .any(|e| e.status == broomie_core::PolicyEnvelopeStatus::Active);
                }
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "gui_m.envelope.title"),
                    msg,
                    None,
                );
                self.busy = false;
            }
            CoreEvent::ProcessDetailReady(detail) => {
                if self.selected_process_pid.is_none()
                    || self.selected_process_pid == Some(detail.pid)
                {
                    self.selected_process_pid = Some(detail.pid);
                    if self.selected_process_cpu_history.is_empty() {
                        self.selected_process_cpu_history
                            .push_back(detail.cpu_percent);
                        self.selected_process_ram_history
                            .push_back((detail.mem_bytes as f64 / (1024.0 * 1024.0)) as f32);
                    }
                    self.selected_process_detail = Some(*detail);
                }
            }
            CoreEvent::ProcessQuitResult {
                pid: _,
                force,
                succeeded,
                message,
            } => {
                let lang = self.active_lang();
                self.busy = false;
                self.status_message = message.clone();
                self.push_toast(
                    if succeeded {
                        GuiToastLevel::Success
                    } else {
                        GuiToastLevel::Error
                    },
                    tr(
                        lang,
                        if force {
                            "monitor.force_kill_btn"
                        } else {
                            "monitor.quit_btn"
                        },
                    ),
                    message,
                    None,
                );
            }
            CoreEvent::MonitorSnapshotExported {
                path,
                format,
                bytes_written,
            } => {
                let lang = self.active_lang();
                self.busy = false;
                let fmt_str = match format {
                    super::MonitorExportFormat::Json => "JSON",
                    super::MonitorExportFormat::Markdown => "Markdown",
                };
                let size_str = format_bytes_localized(lang, bytes_written);
                let path_str = path.display().to_string();
                let msg = tr_fmt(
                    lang,
                    "monitor.export_success",
                    &[
                        ("format", fmt_str),
                        ("size", &size_str),
                        ("path", &path_str),
                    ],
                );
                self.last_monitor_snapshot_export = Some((path, format, bytes_written));
                self.status_message = msg.clone();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "gui.monitor.export_snapshot"),
                    msg,
                    None,
                );
            }
            _ => {
                self.handle_m3_event(&event);
            }
        }
    }
}
