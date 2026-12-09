use std::collections::BTreeSet;
use std::path::PathBuf;

use broomie_core::monitor::SmartHealthGrade;
use broomie_core::storage::{InstallTraceRecord, VaultEntryRecord};
use broomie_core::{CoreEvent, DeletionMode, DiagnosticLevel};
use broomie_i18n::{tr, tr_fmt};

use super::tasks_toasts::is_blocker_task_error_message;
use super::*;

impl GuiState {
    pub(super) fn apply_extended_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::AppFactoryResetReady { app, remnants } => {
                let total_bytes: u64 = remnants
                    .iter()
                    .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                self.status_message = format!(
                    "Factory reset for {}: {} remnant(s) ({})",
                    app.name,
                    remnants.len(),
                    format_bytes(total_bytes)
                );
                if remnants.is_empty() {
                    let lang = self.active_lang();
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
                let total_bytes: u64 = remnants
                    .iter()
                    .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                self.status_message = format!(
                    "Forced uninstall scan for {}: {} remnant(s) ({})",
                    target.display(),
                    remnants.len(),
                    format_bytes(total_bytes)
                );
                self.forced_uninstall_preview = Some((target, remnants));
                self.busy = false;
            }
            CoreEvent::SentinelLeftoverItemsReady { event_id, items } => {
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                self.status_message = format!(
                    "Sentinel event #{event_id}: {} leftover item(s) ({})",
                    items.len(),
                    format_bytes(total_bytes)
                );
                self.sentinel_leftover_items = Some((event_id, items.clone()));
                if items.is_empty() {
                    let lang = self.active_lang();
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "toast.source.sentinel"),
                        tr_fmt(
                            lang,
                            "toast.sentinel.no_cleanable",
                            &[("id", &event_id.to_string())],
                        ),
                        None,
                    );
                } else {
                    let lang = self.active_lang();
                    let count_str = items.len().to_string();
                    let size_str = format_bytes(total_bytes);
                    let id_str = event_id.to_string();
                    let msg = broomie_i18n::tr_args(
                        lang,
                        "gui.state.move_leftover_item_s_from",
                        &[&count_str, &size_str],
                    )
                    .replace("{event_id}", &id_str);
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
                self.status_message =
                    format!("Browser domain storage: {} domain(s)", entries.len());
                self.browser_domains = entries;
                self.prune_domain_selection();
                self.busy = false;
            }
            CoreEvent::BrowserExtensionsReady(extensions) => {
                let risky = extensions
                    .iter()
                    .filter(|e| !e.risk_flags.is_empty())
                    .count();
                self.status_message = format!(
                    "Browser extensions: {} installed ({risky} flagged)",
                    extensions.len()
                );
                self.browser_extensions = extensions;
                self.busy = false;
            }
            CoreEvent::PredictiveSmartReady { reports, trends } => {
                let failing = reports
                    .iter()
                    .filter(|r| r.grade == SmartHealthGrade::Failing)
                    .count();
                let warning = reports
                    .iter()
                    .filter(|r| r.grade == SmartHealthGrade::Warning)
                    .count();
                self.status_message = format!(
                    "Predictive S.M.A.R.T.: {} drive(s) ({failing} failing, {warning} warning)",
                    reports.len()
                );
                self.predictive_smart_reports = reports;
                self.predictive_smart_trends = trends;
                self.busy = false;
            }
            CoreEvent::CleanupPlanReady(plan) => {
                let sha_short: String = plan.plan_sha256.chars().take(12).collect();
                self.status_message = format!(
                    "Cleanup plan ready: {} item(s) ({}) • sha256:{sha_short}...",
                    plan.items.len(),
                    format_bytes(plan.total_bytes)
                );
                self.last_cleanup_plan = Some(*plan);
                self.busy = false;
            }
            CoreEvent::AiModelsReady(inventory) => {
                self.status_message = format!(
                    "AI models: {} model(s), {} orphan(s), {} duplicate cluster(s) ({})",
                    inventory.models.len(),
                    inventory.orphan_blobs.len(),
                    inventory.duplicate_clusters.len(),
                    format_bytes(inventory.total_bytes)
                );
                self.ai_models = Some(*inventory);
                self.reset_list_page(GuiListKind::DevAiDuplicates);
                self.reset_list_page(GuiListKind::DevAiModels);
                self.reset_list_page(GuiListKind::DevAiOrphans);
                self.busy = false;
            }
            CoreEvent::AgentStorageReady(report) => {
                let present: BTreeSet<String> =
                    report.entries.iter().map(|e| e.id.clone()).collect();
                self.selected_agent_storage_ids
                    .retain(|id| present.contains(id));
                for entry in &report.entries {
                    if entry.is_selected_by_default {
                        self.selected_agent_storage_ids.insert(entry.id.clone());
                    }
                }
                self.status_message = format!(
                    "Agent storage: {} store(s) ({})",
                    report.entries.len(),
                    format_bytes(report.total_bytes)
                );
                self.agent_storage = Some(*report);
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
                let orphaned = report.worktrees.iter().filter(|w| w.is_orphaned).count();
                self.status_message = format!(
                    "Git hygiene: {} repo(s), {orphaned} orphaned worktree(s) ({})",
                    report.repos.len(),
                    format_bytes(report.total_orphaned_worktree_bytes)
                );
                self.git_hygiene = Some(*report);
                self.reset_list_page(GuiListKind::DevGitWorktrees);
                self.reset_list_page(GuiListKind::DevGitRepos);
                self.busy = false;
            }
            CoreEvent::GitReposOptimized(summary) => {
                let msg = if summary.dry_run {
                    format!(
                        "Git optimize dry-run: {} repo(s) previewed (~{} est. reclaimable)",
                        summary.succeeded,
                        format_bytes(summary.total_reclaimed_bytes)
                    )
                } else {
                    format!(
                        "Git optimize: {} succeeded, {} skipped, {} failed ({} -> {}, reclaimed {})",
                        summary.succeeded,
                        summary.skipped,
                        summary.failed,
                        format_bytes(summary.total_before_bytes),
                        format_bytes(summary.total_after_bytes),
                        format_bytes(summary.total_reclaimed_bytes),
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
                    tr(self.active_lang(), "git_hygiene.repo.summary_title"),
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
                let total_entries = inventory.xcode.entries.len()
                    + inventory.android_gradle.entries.len()
                    + inventory.toolchains.entries.len()
                    + inventory.containers.images.len()
                    + inventory.vm_disks.disks.len();
                self.status_message = format!(
                    "Dev infra: {total_entries} entry(s), containers {} reclaimable",
                    format_bytes(inventory.containers.total_reclaimable_bytes)
                );
                self.dev_infra = Some(*inventory);
                self.reset_list_page(GuiListKind::DevInfraXcode);
                self.reset_list_page(GuiListKind::DevInfraAndroidGradle);
                self.reset_list_page(GuiListKind::DevInfraToolchains);
                self.reset_list_page(GuiListKind::DevInfraVmDisks);
                self.busy = false;
            }
            CoreEvent::PersistenceAuditReady(report) => {
                self.status_message = format!(
                    "Persistence audit: {} total ({} unsigned, {} invalid, {} missing)",
                    report.total_count,
                    report.unsigned_count,
                    report.invalid_sig_count,
                    report.missing_binary_count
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
                self.status_message = format!(
                    "Metadata inspection: {} finding(s){} ({} removable)",
                    report.findings.len(),
                    if report.has_gps { " [GPS]" } else { "" },
                    format_bytes(report.removable_bytes)
                );
                self.metadata_report = Some(*report);
                self.busy = false;
            }
            CoreEvent::MetadataScrubCompleted(results) => {
                let scrubbed_count = results.iter().filter(|r| r.scrubbed).count();
                let dry_run = results.iter().any(|r| r.dry_run);
                let tag = if dry_run { " (dry-run)" } else { "" };
                self.status_message = format!(
                    "Metadata scrub{tag}: {} file(s) processed ({scrubbed_count} scrubbed)",
                    results.len()
                );
                let lang = self.active_lang();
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
                self.status_message = format!("OS activity traces: {} entry(s)", entries.len());
                self.os_traces = entries;
                self.busy = false;
            }
            CoreEvent::SecretHygieneReady(report) => {
                self.status_message = format!(
                    "Secret hygiene: {} finding(s) across {} scanned file(s) ({} high)",
                    report.findings.len(),
                    report.scanned_files,
                    report.high_count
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
                self.status_message =
                    format!("Privacy permissions: {} entry(s)", report.entries.len());
                self.privacy_permissions = Some(*report);
                self.busy = false;
            }
            CoreEvent::VolumeSanitizationReady(profile) => {
                self.status_message = format!(
                    "Volume sanitization: {} (SSD={}, CoW={})",
                    profile.filesystem.as_deref().unwrap_or("unknown"),
                    profile
                        .is_ssd
                        .map(|b| if b { "yes" } else { "no" })
                        .unwrap_or("unknown"),
                    if profile.is_cow_fs { "yes" } else { "no" }
                );
                self.volume_sanitization = Some(profile);
                self.busy = false;
            }
            CoreEvent::VolumeSpaceBreakdownReady(breakdown) => {
                self.status_message = format!(
                    "Volume space breakdown: {} scanned / {} used ({} purgeable)",
                    format_bytes(breakdown.scanned_bytes),
                    format_bytes(breakdown.used_bytes),
                    format_bytes(breakdown.purgeable_bytes),
                );
                self.volume_space_breakdown = Some(*breakdown);
                self.busy = false;
            }
            CoreEvent::UniversalUpgradePlanReady(plan) => {
                self.status_message = format!(
                    "Universal upgrade plan: {} ready, {} pinned, {} cooldown, {} manual",
                    plan.ready_count,
                    plan.skipped_pinned_count,
                    plan.skipped_cooldown_count,
                    plan.manual_only_count,
                );
                self.universal_upgrade_plan = Some(*plan);
                self.busy = false;
            }
            CoreEvent::UniversalUpgradeApplied(res) => {
                let tag = if res.dry_run { " (dry-run)" } else { "" };
                self.status_message = format!(
                    "Universal upgrade{tag}: {} succeeded, {} failed, {} skipped",
                    res.succeeded, res.failed, res.skipped
                );
                let level = if res.failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                let lang = self.active_lang();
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
                let path_note = saved_path
                    .as_ref()
                    .map(|p| format!(" -> {}", p.display()))
                    .unwrap_or_default();
                self.status_message = format!(
                    "Machine bundle exported: {} package(s), {} Sparkle app(s){path_note}",
                    bundle.packages.len(),
                    bundle.sparkle_apps.len(),
                );
                let lang = self.active_lang();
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
                self.status_message = format!(
                    "Bundle diff: +{} added, -{} removed, ~{} changed ({} unchanged)",
                    diff.added.len(),
                    diff.removed.len(),
                    diff.changed.len(),
                    diff.unchanged_count,
                );
                self.machine_bundle_diff = Some(*diff);
                self.busy = false;
            }
            CoreEvent::DdrescueProgress(prog) => {
                self.recovery.imaging = true;
                if prog.thermal_paused {
                    let temp_str = prog
                        .temperature_c
                        .map(|t| format!("{t:.0}"))
                        .unwrap_or_else(|| "55+".to_string());
                    self.status_message = tr_fmt(
                        self.active_lang(),
                        "ddrescue.thermal_paused_banner",
                        &[("temp", &temp_str)],
                    );
                } else {
                    self.status_message = format!(
                        "ddrescue {} pass {}: {} rescued / {} ({} bad)",
                        prog.phase,
                        prog.pass,
                        format_bytes(prog.bytes_rescued),
                        format_bytes(prog.total_bytes),
                        format_bytes(prog.bytes_bad),
                    );
                }
                self.recovery.ddrescue_progress = Some(prog);
            }
            CoreEvent::DdrescueCompleted(summary) => {
                self.recovery.imaging = false;
                let level = if summary.completed && !summary.cancelled {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                self.status_message = format!(
                    "ddrescue {} ({} rescued, {} bad, mapfile {})",
                    if summary.cancelled {
                        "paused/cancelled"
                    } else {
                        "complete"
                    },
                    format_bytes(summary.bytes_rescued),
                    format_bytes(summary.bytes_bad),
                    summary.mapfile_path.display(),
                );
                let lang = self.active_lang();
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
                self.status_message = format!(
                    "Lost partition search: {} partition(s) found on {}",
                    report.partitions.len(),
                    report.source_path.display(),
                );
                self.recovery.lost_partitions = Some(*report);
                self.busy = false;
            }
            CoreEvent::ProcessBandwidthReady(snap) => {
                self.status_message = format!(
                    "Process bandwidth: RX {}/s, TX {}/s ({} process(es))",
                    format_bytes(snap.total_rx_bytes_per_sec),
                    format_bytes(snap.total_tx_bytes_per_sec),
                    snap.processes.len(),
                );
                self.process_bandwidth = Some(*snap);
                self.rebuild_process_cache();
                self.busy = false;
            }
            CoreEvent::DeepSensorsReady(snap) => {
                self.status_message = format!(
                    "Deep sensors: {} GPU(s), {} GPU process(es)",
                    snap.gpus.len(),
                    snap.process_gpu_usage.len(),
                );
                self.deep_sensors = Some(*snap);
                self.busy = false;
            }
            CoreEvent::BootProfileReady(report) => {
                let boot_ms_str = report.total_boot_ms.to_string();
                let phases_str = report.phases.len().to_string();
                let slow_str = report.slowest_services.len().to_string();
                self.status_message = broomie_i18n::tr_args(
                    self.active_lang(),
                    "gui.state.boot_profile_ms_phase_s",
                    &[&boot_ms_str, &phases_str, &slow_str],
                );
                self.boot_profile = Some(*report);
                self.mark_section_loaded(GuiSection::Monitor);
                self.busy = false;
            }
            CoreEvent::InstallBaselineReady(snapshot) => {
                self.status_message = format!(
                    "Captured install baseline '{}' ({} entries)",
                    snapshot.label,
                    snapshot.entries.len(),
                );
                self.install_baseline = Some(*snapshot);
                self.busy = false;
            }
            CoreEvent::InstallDiffReady(report) => {
                self.status_message = format!(
                    "Install diff '{}': {} added, {} modified ({})",
                    report.app_name,
                    report.added_paths.len(),
                    report.modified_paths.len(),
                    format_bytes(report.total_added_bytes),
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
                self.status_message = format!("Loaded {} install trace(s)", records.len());
                self.install_traces = records;
                self.busy = false;
            }
            CoreEvent::InstallTraceDeleted { id, deleted } => {
                if deleted {
                    self.install_traces.retain(|t| t.id != id);
                    self.status_message = format!("Deleted install trace {id}");
                } else {
                    self.status_message = format!("Install trace {id} not found");
                }
                self.busy = false;
            }
            CoreEvent::VaultProtected(outcome) => {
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
                self.status_message = format!(
                    "Protected {} in Recovery Vault ({}, {})",
                    item.original_path.display(),
                    format_bytes(item.size_bytes),
                    if item.used_cow_clone {
                        "CoW Reflink"
                    } else {
                        "Full Copy"
                    },
                );
                let lang = self.active_lang();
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
                self.status_message = format!("Loaded {} Recovery Vault entry(s)", entries.len());
                self.recovery.vault_entries = entries;
                self.busy = false;
            }
            CoreEvent::VaultRestored(outcome) => {
                self.status_message = format!(
                    "Vault restore {}: {} ({})",
                    if outcome.dry_run {
                        "preview"
                    } else {
                        "complete"
                    },
                    outcome.destination.display(),
                    format_bytes(outcome.bytes_written),
                );
                let lang = self.active_lang();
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
                self.status_message = format!(
                    "Pruned {} expired vault entry(s) ({} freed)",
                    summary.removed_count,
                    format_bytes(summary.freed_bytes),
                );
                let lang = self.active_lang();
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
                self.status_message = format!(
                    "MP4/MOV repair {}: {} video / {} audio samples ({})",
                    if report.dry_run {
                        "dry-run"
                    } else {
                        "complete"
                    },
                    report.reconstructed_video_samples,
                    report.reconstructed_audio_samples,
                    format_bytes(report.bytes_written),
                );
                let lang = self.active_lang();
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
                self.status_message = format!(
                    "Reclaimed analytics ({}d): {} across {} item(s)",
                    analytics.days,
                    format_bytes(analytics.total_bytes),
                    analytics.total_items,
                );
                self.space_reclaimed_analytics = Some(*analytics);
                self.busy = false;
            }
            CoreEvent::SmartCareContextReady(evaluation) => {
                self.status_message = if evaluation.should_run {
                    format!(
                        "Smart Care context ready ({} low-disk alert(s))",
                        evaluation.low_disk_alerts.len()
                    )
                } else {
                    format!(
                        "Smart Care context deferred ({} reason(s), {} low-disk alert(s))",
                        evaluation.defer_reasons.len(),
                        evaluation.low_disk_alerts.len()
                    )
                };
                self.smart_care_context = Some(*evaluation);
                self.busy = false;
            }
            CoreEvent::CleanerMlImported(report) => {
                self.status_message = format!(
                    "CleanerML '{}': {} rule(s) imported, {} warning(s), {} rejected",
                    report.source_label,
                    report.imported_rules.len(),
                    report.warnings.len(),
                    report.rejected_entries.len(),
                );
                let level = if report.rejected_entries.is_empty() {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                let lang = self.active_lang();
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
                self.status_message = format!(
                    "Community rule '{}' {} ({} warning(s))",
                    rule_id,
                    if dry_run {
                        "validated (dry-run)"
                    } else {
                        "installed"
                    },
                    warnings.len(),
                );
                let lang = self.active_lang();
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
                self.status_message = format!(
                    "Package Lens: {} packaged ({}), {} unpackaged ({})",
                    report.pkg_owned_files,
                    format_bytes(report.pkg_owned_bytes),
                    report.unpackaged_files,
                    format_bytes(report.unpackaged_bytes),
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
                self.update_silent_auto_check = false;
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
                    self.status_message = format!("Error: {msg}");
                    self.busy = false;
                }
            }
            CoreEvent::TrashEmptied(summary) => {
                self.busy = false;
                let lang = self.active_lang();
                let count_str = summary.items_removed.to_string();
                let size_str = format_bytes(summary.bytes_freed);
                let failed_str = summary.failed_count.to_string();

                let (level, toast_msg) = if summary.dry_run {
                    (
                        GuiToastLevel::Info,
                        broomie_i18n::tr(lang, "recovery.trash.empty_dry_run_toast")
                            .replace("{count}", &count_str)
                            .replace("{size}", &size_str),
                    )
                } else {
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
                    self.large_files_scanned_min_age = None;
                    self.recovery_trash_reload_needed = true;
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
                                broomie_i18n::tr(lang, "recovery.trash.emptied_toast")
                                    .replace("{count}", &count_str)
                                    .replace("{size}", &size_str),
                            )
                        }
                    } else if summary.items_removed > 0 {
                        self.post_clean_trash_pending_bytes = self
                            .post_clean_trash_pending_bytes
                            .saturating_sub(summary.bytes_freed);
                        (
                            GuiToastLevel::Warn,
                            broomie_i18n::tr(lang, "recovery.trash.empty_partial_toast")
                                .replace("{count}", &count_str)
                                .replace("{size}", &size_str)
                                .replace("{failed}", &failed_str),
                        )
                    } else {
                        (
                            GuiToastLevel::Error,
                            broomie_i18n::tr(lang, "recovery.trash.empty_failed_toast")
                                .replace("{failed}", &failed_str),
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
                self.status_message = format!(
                    "{}: {} server(s), {} finding(s)",
                    tr(self.active_lang(), "mcp_sec.title"),
                    report.servers.len(),
                    report.findings.len()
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
                let restored_str = report.restored_count.to_string();
                self.status_message = tr_fmt(
                    lang,
                    "flight.rewind_done",
                    &[("id", &report.session_id), ("restored", &restored_str)],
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
                let files_str = report.files_deduplicated.to_string();
                let bytes_str = format_bytes(report.total_reclaimed_bytes);
                self.status_message = tr_fmt(
                    lang,
                    "worktree.dedupe_done",
                    &[("files", &files_str), ("bytes", &bytes_str)],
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
                self.proposal_uri_draft = inspection.proposal.uri.clone();
                #[cfg(feature = "rune-ui")]
                {
                    self.v14_edits.proposal_uri.text = self.proposal_uri_draft.clone();
                }
                self.status_message = format!(
                    "{}: {} ({:?})",
                    tr(self.active_lang(), "proposal.title"),
                    inspection.proposal.uri,
                    inspection.status
                );
                self.verified_proposal = Some(inspection);
                self.busy = false;
            }
            CoreEvent::SignedCleanupProposalApplied(summary) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} ({} items)",
                    tr(lang, "proposal.status_applied"),
                    format_bytes(summary.freed_bytes),
                    summary.succeeded_count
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
                self.status_message = format!(
                    "{}: {} spike(s)",
                    tr(self.active_lang(), "forensics.title"),
                    graph.spikes.len()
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
                self.status_message = format!(
                    "{}: {} holder(s)",
                    tr(self.active_lang(), "locks.title"),
                    report.holders.len()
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
                self.status_message = format!(
                    "{}: {} ({})",
                    tr(lang, "sleep.title"),
                    rec.display_name,
                    rec.state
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
            CoreEvent::ProBalancePassReady(report) => {
                let lang = self.active_lang();
                let count_s = report.outcomes.len().to_string();
                self.status_message =
                    tr_fmt(lang, "probalance.status_active", &[("count", &count_s)]);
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
                self.status_message = tr_fmt(
                    lang,
                    "pcap.exported_status",
                    &[
                        ("count", &packet_count.to_string()),
                        ("bytes", &format_bytes(bytes_written)),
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
                self.status_message = tr_fmt(
                    lang,
                    "pcap.inspected_status",
                    &[
                        ("count", &report.packet_count.to_string()),
                        ("path", &report.magic),
                    ],
                );
                self.last_pcap_inspect = Some(report);
                self.busy = false;
            }
            CoreEvent::Winapp2ImportReady(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "winapp2.installed_status",
                    &[
                        ("count", &report.imported_rules.len().to_string()),
                        ("sha256", &report.sha256),
                    ],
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
                self.status_message = format!(
                    "{}: {} ok / {} failed / {} manual",
                    tr(lang, "uninstaller.batch_title"),
                    report.succeeded_count,
                    report.failed_count,
                    report.manual_required_count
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
                self.status_message = format!(
                    "{}: {} candidate(s)",
                    tr(self.active_lang(), "hygiene.sanitizer_title"),
                    report.candidates.len()
                );
                self.filename_sanitize_report = Some(report);
                self.busy = false;
            }
            CoreEvent::FilenameSanitizeApplied(res) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} renamed ({} skipped)",
                    tr(lang, "hygiene.sanitizer_title"),
                    res.renamed_count,
                    res.skipped_collision_count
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
                self.status_message = tr_fmt(
                    lang,
                    "hygiene.elf_savings_fmt",
                    &[
                        ("count", &report.elf.non_stripped_binaries.len().to_string()),
                        ("bytes", &format_bytes(report.elf.total_strippable_bytes)),
                    ],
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
                        &[("bytes", &format_bytes(report.bytes_written))],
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
                self.status_message = tr_fmt(
                    lang,
                    "pup.results_summary",
                    &[
                        ("count", &report.findings.len().to_string()),
                        ("scanned", &report.scanned_files.to_string()),
                    ],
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
                    format_bytes(outcome.bytes_written)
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
                self.status_message = format!(
                    "Bundle drift: +{} / -{} / ~{}",
                    diff.added.len(),
                    diff.removed.len(),
                    diff.changed.len()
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
                let kind_s = format!("{:?}", info.container_kind);
                let msg = tr_fmt(
                    lang,
                    "unlock.unlocked_status",
                    &[("kind", &kind_s), ("id", &session_id)],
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
                    format_bytes(domain_bytes),
                    format_bytes(total_bytes),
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
                let count_s = rep.bad_ranges_filled.to_string();
                let msg = tr_fmt(lang, "ddrescue.fill_mode_done", &[("sectors", &count_s)]);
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
                self.status_message = format!(
                    "{}: {} file(s)",
                    tr(lang, "ddrescue.corruption_impact_btn"),
                    reports.len()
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
                self.status_message = tr_fmt(
                    lang,
                    "forensics.keyword_hits",
                    &[
                        ("count", &report.hits.len().to_string()),
                        ("bytes", &format_bytes(report.bytes_searched)),
                    ],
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
                self.status_message = tr_fmt(
                    lang,
                    "carver_rules.custom_rule_count",
                    &[("count", &count.to_string())],
                );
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
                self.status_message = format!(
                    "{}: {} drive(s)",
                    tr(lang, "smart_story.title"),
                    self.smart_stories.len()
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
                self.status_message = format!(
                    "{}: {} item(s) ({})",
                    tr(lang, "evac.wizard_title"),
                    plan.items.len(),
                    format_bytes(plan.total_bytes)
                );
                self.recovery.evacuation_wizard_open = true;
                self.recovery.evacuation_plan = Some(plan);
                self.busy = false;
            }
            CoreEvent::EmergencyEvacuationCompleted(summary) => {
                let lang = self.active_lang();
                let msg = tr_fmt(
                    lang,
                    "evac.done",
                    &[
                        ("count", &summary.files_copied.to_string()),
                        ("bytes", &format_bytes(summary.bytes_copied)),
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
                let msg = tr_fmt(
                    lang,
                    "acr.gops_stitched",
                    &[
                        ("gops", &report.gop_clusters_linked.to_string()),
                        ("streams", &report.output_files.len().to_string()),
                    ],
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
                        "{}: {:?} ({})",
                        tr(lang, "raid.title"),
                        inspection.level,
                        format_bytes(inspection.logical_size_bytes)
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
                self.status_message = format!(
                    "{}: {} ({} entries)",
                    tr(lang, "homelab.ssh_scan_btn"),
                    report.target.host,
                    report.entry_count
                );
                self.remote_ssh_report = Some(report);
                self.busy = false;
            }
            CoreEvent::RemoteUpgradePlanReady(plan) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} host(s)",
                    tr(lang, "homelab.remote_upgrade_title"),
                    plan.hosts.len()
                );
                self.remote_upgrade_plan = Some(plan);
                self.busy = false;
            }
            CoreEvent::RemoteUpgradeApplied(report) => {
                let lang = self.active_lang();
                self.status_message = format!(
                    "{}: {} succeeded / {} failed",
                    tr(lang, "homelab.remote_upgrade_title"),
                    report.succeeded_hosts,
                    report.failed_hosts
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
                let msg = tr_fmt(
                    lang,
                    "ecmp.divergent_paths",
                    &[("paths", &report.distinct_path_count.to_string())],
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
            CoreEvent::NsrlKnownGoodFiltered(report) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "nsrl.skipped_count",
                    &[("count", &report.skipped_known_good.to_string())],
                );
                self.recovery.nsrl_filter_report = Some(report);
            }
            _ => {}
        }
    }
}
