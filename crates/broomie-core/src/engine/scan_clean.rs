use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use broomie_analyzer::find_empty_and_broken;
use broomie_cleaners::dev::docker::{conflicting_prune_ids_for, is_docker_system_prune_item};
use broomie_cleaners::fs_util::{is_excluded, measure_path};
use broomie_cleaners::privacy::{
    inspect_file_metadata, scan_os_activity_traces, scrub_file_metadata,
};
use broomie_cleaners::{
    CleanItem, CleanerCategory, CleanerProgress, GitOptimizeSummary, GitRepoOptimizeOutcome,
    GitRepoOptimizeRequest, ProjectActivityStatus, ScanContext, ScanFilter,
    cargo_sweep_items_for_target, inspect_browser_domain_storage_with_cancel,
    inspect_single_git_repo, merge_whitelist_excludes, plan_git_repo_optimize_commands,
    probe_container_inventory, scan_agent_storage_with_inspector, scan_ai_models,
    scan_android_gradle_inventory, scan_cloud_storage_summary, scan_external_volume,
    scan_git_hygiene_with_processes, scan_toolchains_inventory, scan_vm_disk_inventory,
    scan_xcode_inventory,
};
use broomie_platform::{ElevationCredential, is_read_only_filesystem};
use broomie_storage::AuditRecord;
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::{DeletionMode, ScanProfile};
use crate::error::{BroomieError, SafetyError};
use crate::events::{CleanItemOutcome, CleanSummary, CoreEvent, DevInfraInventory, ScanSummary};
use crate::hygiene::{
    HygieneRunRecord, HygieneScheduleSpec, build_dev_cache_sweep_plan,
    format_smart_care_defer_reasons, hygiene_timer_status_with_runner,
    install_hygiene_timer_with_runner, install_hygiene_timer_with_spec_and_runner,
    record_hygiene_deferred, record_hygiene_run, select_hygiene_items,
    uninstall_hygiene_timer_with_runner, validate_hygiene_profile_name,
};
use crate::optimizer::{OptimizationRegistry, OptimizeContext};
use crate::plan::build_cleanup_plan;
use crate::pre_mutation::PreMutationPlan;
use crate::smart_care::{SmartCareApplyResult, SmartCareReport, filter_smart_care_safe_items};

use super::RealCoreBackend;

impl RealCoreBackend {
    pub(super) fn scan_params(
        profile: ScanProfile,
        filter: Option<ScanFilter>,
    ) -> (ScanFilter, bool) {
        match filter {
            Some(f) => {
                let scan_home = profile != ScanProfile::Quick
                    || f.categories
                        .as_ref()
                        .is_none_or(|cats| cats.contains(&CleanerCategory::DevProject));
                (f, scan_home)
            }
            None => match profile {
                ScanProfile::Quick => (
                    ScanFilter {
                        categories: Some(vec![
                            CleanerCategory::System,
                            CleanerCategory::Browser,
                            CleanerCategory::App,
                            CleanerCategory::Privacy,
                        ]),
                        only_ids: None,
                        include_elevation_locked: true,
                    },
                    false,
                ),
                ScanProfile::Dev => (
                    ScanFilter {
                        categories: Some(vec![
                            CleanerCategory::DevGlobal,
                            CleanerCategory::DevProject,
                            CleanerCategory::AiAgent,
                        ]),
                        only_ids: None,
                        include_elevation_locked: false,
                    },
                    true,
                ),
                ScanProfile::Deep => (
                    ScanFilter {
                        categories: None,
                        only_ids: None,
                        include_elevation_locked: true,
                    },
                    true,
                ),
            },
        }
    }

    pub(super) async fn run_clean_with_progress(
        &self,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<CleanSummary, BroomieError> {
        self.run_clean_with_progress_and_staging(
            items,
            mode,
            allow_active,
            self.async_staging,
            events,
            cancel,
        )
        .await
    }

    pub(super) async fn run_clean_with_progress_and_staging(
        &self,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        interactive_staging: bool,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<CleanSummary, BroomieError> {
        let guard = self.guard.clone();
        let pre_mutation_guard = self.pre_mutation_guard();
        let inspector = self.inspector.clone();
        let storage = self.storage_arc();
        let cancel_bg = cancel.clone();
        let progress_tx = super::CoalescingProgressSender::spawn(events.clone());
        let progress_handle = progress_tx.handle();
        let staging = if mode == DeletionMode::Permanent
            && (self.async_staging || interactive_staging)
            && std::env::var_os("CI").is_none()
            && std::env::var_os("GITHUB_ACTIONS").is_none()
        {
            crate::safety::StagingPolicy::AsyncIfEligible { item_bytes_hint: 0 }
        } else {
            crate::safety::StagingPolicy::SyncOnly
        };

        let res = tokio::task::spawn_blocking(move || {
            let plan = PreMutationPlan::for_clean_items_with_policy_mode(
                &items,
                mode,
                pre_mutation_guard.policy().mode,
            );
            let snap_outcome = pre_mutation_guard.protect_with_cancel(
                &plan,
                &cancel_bg,
                Some(&|prog| {
                    progress_handle.update(CoreEvent::CleanProgress {
                        completed: prog.completed_files,
                        total: prog.total_files,
                        freed_bytes: 0,
                    });
                }),
            )?;
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            guard.execute_clean_with_progress_and_staging(
                &items,
                mode,
                allow_active,
                inspector.as_ref(),
                storage.as_deref(),
                &cancel_bg,
                Some(&|completed, total, freed_bytes| {
                    progress_handle.update(CoreEvent::CleanProgress {
                        completed,
                        total,
                        freed_bytes,
                    });
                }),
                snap_outcome.snapshot_ref_json.as_deref(),
                staging,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("clean task join error: {e}")))?;
        progress_tx.finish().await;
        res
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn cmd_scan_cleaners(
        &self,
        profile: ScanProfile,
        filter: Option<ScanFilter>,
        idle_days_override: Option<u64>,
        include_recent_projects: bool,
        sweep_days: Option<u64>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let started = Instant::now();
        let cfg = self.read_config();
        let idle_days = idle_days_override.unwrap_or(cfg.idle_days);
        let (effective_filter, scan_home_projects) = Self::scan_params(profile, filter);

        let (prog_tx, mut prog_rx) = mpsc::channel::<CleanerProgress>(256);
        let events_fwd = events.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(prog) = prog_rx.recv().await {
                if events_fwd
                    .send(CoreEvent::ScanProgress {
                        module_id: prog.module_id,
                        scanned_files: prog.scanned_files,
                        found_bytes: prog.found_bytes,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let effective_excludes = merge_whitelist_excludes(&self.paths, &cfg.excludes);
        let mut items = {
            let ctx = ScanContext {
                profile: &self.profile,
                paths: &self.paths,
                inspector: self.inspector.as_ref(),
                idle_days_threshold: idle_days,
                excludes: &effective_excludes,
                whitelist_domains: &cfg.whitelist_domains,
                scan_home_projects,
                include_recent_projects,
                progress_tx: Some(prog_tx),
            };
            self.registry
                .scan_all_with_sweep_days(&ctx, &effective_filter, sweep_days, &cancel)
                .await?
        };

        if let Err(err) = forwarder.await {
            tracing::debug!(%err, "scan progress forwarder ended unexpectedly");
        }

        if let Some(max_age_days) = sweep_days {
            // `HomeProjectScanner` (`dev.projects`) already walked each discovered Rust project's
            // `target/` once with `max_age_days` when `sweep_days` was forwarded above; only run
            // `cargo_sweep_items_for_target` on any Rust roots discovered outside `dev.projects`.
            let already_swept_roots: HashSet<PathBuf> = items
                .iter()
                .filter(|item| {
                    item.cleaner_id == "dev.projects"
                        && item.category == CleanerCategory::DevProject
                        && item.path.file_name().and_then(|n| n.to_str()) == Some("target")
                })
                .filter_map(|item| {
                    item.path
                        .parent()
                        .filter(|root| root.join("Cargo.toml").is_file())
                        .map(Path::to_path_buf)
                })
                .collect();

            let mut rust_roots = collect_rust_roots_with_active_pids(&items);
            rust_roots.retain(|(root, _)| !already_swept_roots.contains(root));
            items.retain(|i| {
                if i.cleaner_id != "dev.rust.sweep" {
                    return true;
                }
                let from_already_swept = i
                    .allowed_root
                    .as_ref()
                    .and_then(|target| target.parent())
                    .is_some_and(|root| already_swept_roots.contains(root));
                from_already_swept
                    && !self.guard.is_protected_path(&i.path)
                    && !is_excluded(&i.path, &effective_excludes)
            });
            if !rust_roots.is_empty() {
                let guard = self.guard.clone();
                let excludes = effective_excludes.clone();
                let sweep_items = tokio::task::spawn_blocking(move || {
                    let mut collected = Vec::new();
                    for (root, active_pids) in rust_roots {
                        for mut sweep_item in cargo_sweep_items_for_target(&root, max_age_days) {
                            if guard.is_protected_path(&sweep_item.path)
                                || is_excluded(&sweep_item.path, &excludes)
                            {
                                continue;
                            }
                            if !active_pids.is_empty() {
                                sweep_item.active_pids = active_pids.clone();
                                sweep_item.selected_by_default = false;
                                sweep_item.activity = Some(ProjectActivityStatus::Active {
                                    pids: active_pids.clone(),
                                });
                                let note = format!(
                                    "Active build process detected (PIDs: {:?})",
                                    active_pids
                                );
                                sweep_item.notes = Some(match sweep_item.notes {
                                    Some(existing) => format!("{existing}; {note}"),
                                    None => note,
                                });
                            }
                            collected.push(sweep_item);
                        }
                    }
                    collected
                })
                .await
                .map_err(|e| BroomieError::Other(format!("cargo sweep task join error: {e}")))?;

                let mut seen: HashSet<(String, PathBuf)> = items
                    .iter()
                    .map(|i| (i.id.clone(), i.path.clone()))
                    .collect();
                for sweep_item in sweep_items {
                    if seen.insert((sweep_item.id.clone(), sweep_item.path.clone())) {
                        items.push(sweep_item);
                    }
                }
            }
        }

        let (total_bytes, selected_bytes) = compute_scan_totals(&items);
        let duration_ms = started.elapsed().as_millis() as u64;

        Self::emit(
            &events,
            CoreEvent::ScanCompleted(ScanSummary {
                profile,
                items,
                total_bytes,
                selected_bytes,
                duration_ms,
            }),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_clean_items(
        &self,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        self.cmd_clean_items_with_staging(
            items,
            mode,
            allow_active,
            self.async_staging,
            events,
            cancel,
        )
        .await
    }

    pub(crate) async fn cmd_clean_items_with_staging(
        &self,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        interactive_staging: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let item_paths: Vec<PathBuf> = items.iter().map(|i| i.path.clone()).collect();
        let helper_opt_in = self.read_config().helper_opt_in_enabled;
        let summary = match self
            .run_clean_with_progress_and_staging(
                items,
                mode,
                allow_active,
                interactive_staging,
                &events,
                &cancel,
            )
            .await
        {
            Ok(summary) => summary,
            Err(err) => {
                let err_str = err.to_string();
                super::v13::maybe_emit_failure_locks(
                    "CleanItems",
                    item_paths,
                    &[err_str.as_str()],
                    &events,
                    self.inspector.clone(),
                    helper_opt_in,
                    self.read_only,
                )
                .await;
                return Err(err);
            }
        };
        let lock_err_paths: Vec<PathBuf> = summary
            .outcomes
            .iter()
            .filter(|o| {
                o.error
                    .as_deref()
                    .is_some_and(super::v13::is_lock_related_error_message)
            })
            .map(|o| o.path.clone())
            .collect();
        let lock_err_msgs: Vec<String> = summary
            .outcomes
            .iter()
            .filter_map(|o| o.error.clone())
            .collect();
        if mode != DeletionMode::DryRun && summary.succeeded_count > 0 {
            self.invalidate_disk_scan_metrics();
        }
        Self::emit(&events, CoreEvent::CleanCompleted(summary)).await;
        if !lock_err_paths.is_empty() {
            let lock_err_refs: Vec<&str> = lock_err_msgs.iter().map(String::as_str).collect();
            super::v13::maybe_emit_failure_locks(
                "CleanItems",
                lock_err_paths,
                &lock_err_refs,
                &events,
                self.inspector.clone(),
                helper_opt_in,
                self.read_only,
            )
            .await;
        }
        Ok(())
    }

    pub(super) async fn cmd_inspect_active_clean_blockers(
        &self,
        items: Vec<CleanItem>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let inspector = self.inspector.clone();
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || {
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            Ok(crate::process_quit::inspect_active_clean_blockers(
                &items,
                inspector.as_ref(),
            ))
        })
        .await
        .map_err(|e| {
            BroomieError::Other(format!("inspect active clean blockers join error: {e}"))
        })??;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::ActiveCleanBlockers(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_quit_blocking_processes(
        &self,
        targets: Vec<crate::process_quit::QuitProcessTarget>,
        force: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let report = crate::process_quit::quit_blocking_processes(
            &targets,
            force,
            crate::process_quit::DEFAULT_QUIT_GRACE_TIMEOUT,
            self.inspector.as_ref(),
            self.signaler.as_ref(),
        )
        .await;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::QuitBlockingProcessesCompleted(report)).await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn cmd_clean_items_elevated(
        &self,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        allow_permanent_for_elevated: bool,
        credential: ElevationCredential,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let guard = self.guard.clone();
        let pre_mutation_guard = self.pre_mutation_guard();
        let elevation_runner = self.elevation_runner.clone();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();
        let cancel_bg = cancel.clone();

        let progress_tx = super::CoalescingProgressSender::spawn(events.clone());
        let progress_handle = progress_tx.handle();
        let res = tokio::task::spawn_blocking(move || {
            guard.execute_clean_elevated_with_guard(
                &items,
                mode,
                allow_active,
                allow_permanent_for_elevated,
                &credential,
                elevation_runner.as_ref(),
                inspector.as_ref(),
                storage.as_deref(),
                &cancel_bg,
                Some(&|completed, total, freed_bytes| {
                    progress_handle.update(CoreEvent::CleanProgress {
                        completed,
                        total,
                        freed_bytes,
                    });
                }),
                None,
                Some(&pre_mutation_guard),
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("elevated clean task join error: {e}")))?;
        progress_tx.finish().await;

        match res {
            Ok(summary) => {
                if mode != DeletionMode::DryRun && summary.succeeded_count > 0 {
                    self.invalidate_disk_scan_metrics();
                }
                Self::emit(&events, CoreEvent::CleanCompleted(summary)).await;
                Ok(())
            }
            Err(BroomieError::ElevationAuthFailed(msg)) => {
                Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn cmd_record_elevated_audit(
        &self,
        item: CleanItem,
        outcome: String,
        error: Option<String>,
    ) -> Result<(), BroomieError> {
        if let Some(db) = self.storage.clone() {
            tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
                let record = AuditRecord {
                    id: None,
                    session_id: format!("elevated-{}", Utc::now().timestamp_millis()),
                    timestamp: Utc::now(),
                    cleaner_id: item.cleaner_id,
                    path: item.path.to_string_lossy().into_owned(),
                    size_bytes: item.size_bytes,
                    deletion_mode: "Elevated".to_string(),
                    risk_level: format!("{:?}", item.risk),
                    outcome,
                    error_msg: error,
                };
                db.record_audit(&record)?;
                Ok(())
            })
            .await
            .map_err(|e| BroomieError::Other(format!("audit task join error: {e}")))??;
        }
        Ok(())
    }

    pub(super) async fn cmd_run_smart_care_scan(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let started = Instant::now();
        let cfg = self.read_config();
        let (pre_health, agent_anomalies) = self.sample_health_and_anomalies().await;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let effective_filter = ScanFilter {
            categories: None,
            only_ids: None,
            include_elevation_locked: true,
        };
        let (prog_tx, mut prog_rx) = mpsc::channel::<CleanerProgress>(256);
        let events_fwd = events.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(prog) = prog_rx.recv().await {
                if events_fwd
                    .send(CoreEvent::ScanProgress {
                        module_id: prog.module_id,
                        scanned_files: prog.scanned_files,
                        found_bytes: prog.found_bytes,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let effective_excludes = merge_whitelist_excludes(&self.paths, &cfg.excludes);
        let all_items = {
            let ctx = ScanContext {
                profile: &self.profile,
                paths: &self.paths,
                inspector: self.inspector.as_ref(),
                idle_days_threshold: cfg.idle_days,
                excludes: &effective_excludes,
                whitelist_domains: &cfg.whitelist_domains,
                scan_home_projects: false,
                include_recent_projects: false,
                progress_tx: Some(prog_tx),
            };
            self.registry
                .scan_all(&ctx, &effective_filter, &cancel)
                .await?
        };
        if let Err(err) = forwarder.await {
            tracing::debug!(%err, "smart care progress forwarder ended unexpectedly");
        }
        let (safe_clean_items, skipped_non_safe_count) = filter_smart_care_safe_items(&all_items);
        let (safe_reclaimable_bytes, _) = compute_scan_totals(&safe_clean_items);

        let profile_for_opt = self.profile.clone();
        let paths_for_opt = self.paths.clone();
        let optimizations = tokio::task::spawn_blocking(move || {
            let ctx = OptimizeContext {
                profile: &profile_for_opt,
                paths: &paths_for_opt,
            };
            OptimizationRegistry::with_builtins().scan(&ctx)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("smart care opt join error: {e}")))?;

        let cache_dir = self.paths.cache_dir.clone();
        let cancel_hyg = cancel.clone();
        let hygiene_count = tokio::task::spawn_blocking(move || {
            if !cache_dir.is_dir() {
                return Ok(0usize);
            }
            match find_empty_and_broken(&cache_dir, &cancel_hyg) {
                Ok(hyg) => Ok(hyg.empty_dirs.len() + hyg.broken_symlinks.len()),
                Err(broomie_analyzer::AnalyzerError::Cancelled) => Err(BroomieError::Cancelled),
                Err(err) => {
                    tracing::debug!(%err, "smart care hygiene check unavailable");
                    Ok(0)
                }
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("smart care hygiene join error: {e}")))??;

        let duration_ms = started.elapsed().as_millis() as u64;
        Self::emit(
            &events,
            CoreEvent::SmartCareReady(Box::new(SmartCareReport {
                pre_health,
                safe_clean_items,
                safe_reclaimable_bytes,
                skipped_non_safe_count,
                optimizations,
                agent_anomalies,
                hygiene_count,
                duration_ms,
            })),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_apply_smart_care_safe(
        &self,
        items: Vec<CleanItem>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let (safe_items, skipped_non_safe_or_elevated) = filter_smart_care_safe_items(&items);
        let mode = if dry_run {
            DeletionMode::DryRun
        } else {
            DeletionMode::Trash
        };
        let clean_summary = self
            .run_clean_with_progress(safe_items, mode, false, &events, &cancel)
            .await?;
        if mode != DeletionMode::DryRun {
            self.invalidate_disk_scan_metrics();
        }
        let (post_health, _) = self.sample_health_and_anomalies().await;
        Self::emit(
            &events,
            CoreEvent::SmartCareApplied(Box::new(SmartCareApplyResult {
                clean_summary,
                skipped_non_safe_or_elevated,
                post_health,
                dry_run,
            })),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_run_hygiene_profile(
        &self,
        profile_name: String,
        dry_run: bool,
        scheduled: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        validate_hygiene_profile_name(&profile_name)?;
        let cfg = self.read_config();
        let hygiene_profile = cfg
            .hygiene_profiles
            .iter()
            .find(|p| p.name == profile_name)
            .cloned()
            .ok_or_else(|| {
                BroomieError::NotFound(format!("hygiene profile `{profile_name}` not found"))
            })?;

        if !hygiene_profile.enabled && !dry_run {
            return Err(BroomieError::Other(format!(
                "hygiene profile `{profile_name}` is disabled; enable it in config (`enabled = true`) or pass `dry_run = true` to simulate"
            )));
        }

        let mode = hygiene_profile.effective_deletion_mode(dry_run);
        if scheduled && !dry_run {
            let policy = cfg.smart_care_schedule.clone();
            let inspector = self.inspector.clone();
            let eval = tokio::task::spawn_blocking(move || {
                broomie_monitor::evaluate_smart_care_context(&policy, inspector.as_ref())
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("smart care deferral check join error: {e}"))
            })?;
            if !eval.should_run {
                let reason = format_smart_care_defer_reasons(&eval.defer_reasons);
                tracing::info!(
                    profile = %profile_name,
                    %reason,
                    "scheduled hygiene run deferred by Smart Care rules"
                );
                if let Err(err) = record_hygiene_deferred(&self.paths, &profile_name, mode, &reason)
                {
                    tracing::warn!(%err, "failed to persist hygiene deferral record");
                }
                let deferred_summary = CleanSummary {
                    mode,
                    succeeded_count: 0,
                    skipped_count: 0,
                    failed_count: 0,
                    freed_bytes: 0,
                    session_id: format!("deferred-{profile_name}"),
                    outcomes: vec![CleanItemOutcome {
                        item_id: "smart_care_deferred".to_string(),
                        path: PathBuf::new(),
                        size_bytes: 0,
                        outcome: "Deferred".to_string(),
                        error: Some(reason),
                    }],
                };
                Self::emit(
                    &events,
                    CoreEvent::HygieneProfileCompleted {
                        profile_name,
                        summary: deferred_summary,
                    },
                )
                .await;
                return Ok(());
            }
        }
        let is_dev_sweep = hygiene_profile.is_dev_cache_sweep();

        let scan_categories = hygiene_profile.categories.clone();
        let scan_home_projects = hygiene_profile
            .categories
            .contains(&CleanerCategory::DevProject);
        let include_recent_projects = is_dev_sweep;

        let filter = ScanFilter {
            categories: Some(scan_categories),
            only_ids: None,
            include_elevation_locked: false,
        };
        let effective_excludes = merge_whitelist_excludes(&self.paths, &cfg.excludes);
        let scanned = {
            let ctx = ScanContext {
                profile: &self.profile,
                paths: &self.paths,
                inspector: self.inspector.as_ref(),
                idle_days_threshold: cfg.idle_days,
                excludes: &effective_excludes,
                whitelist_domains: &cfg.whitelist_domains,
                scan_home_projects,
                include_recent_projects,
                progress_tx: None,
            };
            self.registry.scan_all(&ctx, &filter, &cancel).await?
        };

        let mut summary = if is_dev_sweep {
            let inspector = self.inspector.clone();
            let paths = self.paths.clone();
            let guard = self.guard.clone();
            let cli_runner = self.hygiene_cli_runner.clone();
            let allow_live_cli = self.allow_live_host_hygiene_cli;
            let cfg_clone = cfg.clone();
            let effective_excludes_clone = effective_excludes.clone();
            let hp_clone = hygiene_profile.clone();
            let cancel_bg = cancel.clone();

            let plan = tokio::task::spawn_blocking(move || {
                let procs = inspector.list_processes().unwrap_or_default();
                build_dev_cache_sweep_plan(
                    &scanned,
                    &paths,
                    &hp_clone,
                    cfg_clone.idle_days,
                    &effective_excludes_clone,
                    &guard,
                    &procs,
                    cli_runner.as_ref(),
                    allow_live_cli,
                    &cancel_bg,
                )
            })
            .await
            .map_err(|e| BroomieError::Other(format!("dev cache sweep plan join error: {e}")))??;

            let mut file_summary = self
                .run_clean_with_progress(plan.file_items, mode, false, &events, &cancel)
                .await?;

            if !plan.cli_steps.is_empty() {
                let cli_runner = self.hygiene_cli_runner.clone();
                let storage = self.storage_arc();
                let session_id = file_summary.session_id.clone();
                let guard_clone = self.guard.clone();
                let inspector_clone = self.inspector.clone();
                let cancel_bg = cancel.clone();
                let cli_steps = plan.cli_steps;

                let cli_outcomes = tokio::task::spawn_blocking(move || {
                    let mut outcomes = Vec::with_capacity(cli_steps.len());
                    for step in cli_steps {
                        if cancel_bg.is_cancelled() {
                            return Err(BroomieError::Cancelled);
                        }
                        if let Some(reason) = step.skip_reason {
                            if let Some(db) = storage.as_deref()
                                && let Err(err) = db.record_audit(&AuditRecord {
                                    id: None,
                                    session_id: session_id.clone(),
                                    timestamp: Utc::now(),
                                    cleaner_id: "dev.hygiene_sweep".to_string(),
                                    path: step.measure_path.to_string_lossy().into_owned(),
                                    size_bytes: step.estimated_bytes,
                                    deletion_mode: format!("{mode:?}"),
                                    risk_level: "Safe".to_string(),
                                    outcome: "Skipped".to_string(),
                                    error_msg: Some(reason.clone()),
                                })
                            {
                                tracing::warn!(%err, "failed to record skipped hygiene CLI audit");
                            }
                            outcomes.push(CleanItemOutcome {
                                item_id: step.item_id,
                                path: step.measure_path,
                                size_bytes: 0,
                                outcome: "Skipped".to_string(),
                                error: Some(reason),
                            });
                            continue;
                        }

                        if mode == DeletionMode::DryRun {
                            if let Some(db) = storage.as_deref()
                                && let Err(err) = db.record_audit(&AuditRecord {
                                    id: None,
                                    session_id: session_id.clone(),
                                    timestamp: Utc::now(),
                                    cleaner_id: "dev.hygiene_sweep".to_string(),
                                    path: step.measure_path.to_string_lossy().into_owned(),
                                    size_bytes: step.estimated_bytes,
                                    deletion_mode: format!("{mode:?}"),
                                    risk_level: "Safe".to_string(),
                                    outcome: "DryRun".to_string(),
                                    error_msg: None,
                                })
                            {
                                tracing::warn!(%err, "failed to record dry-run hygiene CLI audit");
                            }
                            outcomes.push(CleanItemOutcome {
                                item_id: step.item_id,
                                path: step.measure_path,
                                size_bytes: step.estimated_bytes,
                                outcome: "DryRun".to_string(),
                                error: None,
                            });
                            continue;
                        }

                        let before_bytes =
                            if std::fs::symlink_metadata(&step.measure_path).is_ok() {
                                measure_path(&step.measure_path, &cancel_bg)
                                    .map(|(b, _)| b)
                                    .unwrap_or(step.estimated_bytes)
                            } else {
                                step.estimated_bytes
                            };
                        let args_ref: Vec<&str> = step.args.iter().map(String::as_str).collect();
                        match cli_runner.run(&step.program, &args_ref, &cancel_bg) {
                            Ok(_) => {
                                let after_bytes =
                                    if std::fs::symlink_metadata(&step.measure_path).is_ok() {
                                        measure_path(&step.measure_path, &cancel_bg)
                                            .map(|(b, _)| b)
                                            .unwrap_or(0)
                                    } else {
                                        0
                                    };
                                let freed = before_bytes.saturating_sub(after_bytes);
                                if let Some(db) = storage.as_deref()
                                    && let Err(err) = db.record_audit(&AuditRecord {
                                        id: None,
                                        session_id: session_id.clone(),
                                        timestamp: Utc::now(),
                                        cleaner_id: "dev.hygiene_sweep".to_string(),
                                        path: step.measure_path.to_string_lossy().into_owned(),
                                        size_bytes: freed,
                                        deletion_mode: format!("{mode:?}"),
                                        risk_level: "Safe".to_string(),
                                        outcome: "Deleted".to_string(),
                                        error_msg: None,
                                    })
                                {
                                    tracing::warn!(%err, "failed to record hygiene CLI audit");
                                }
                                outcomes.push(CleanItemOutcome {
                                    item_id: step.item_id,
                                    path: step.measure_path,
                                    size_bytes: freed,
                                    outcome: "Deleted".to_string(),
                                    error: None,
                                });
                            }
                            Err(BroomieError::Cancelled) => return Err(BroomieError::Cancelled),
                            Err(err)
                                if step.item_id == "dev_sweep.go_clean_cache"
                                    && crate::safety::is_cli_tool_unavailable(&err)
                                    && broomie_cleaners::dev::go::is_verified_go_build_cache(
                                        &step.measure_path,
                                    ) =>
                            {
                                let fallback_item = CleanItem {
                                    id: step.item_id.clone(),
                                    cleaner_id: "dev.hygiene_sweep".to_string(),
                                    label: "Go Build Cache (GOCACHE)".to_string(),
                                    allowed_root: step
                                        .measure_path
                                        .parent()
                                        .map(std::path::Path::to_path_buf),
                                    path: step.measure_path.clone(),
                                    size_bytes: before_bytes,
                                    file_count: 1,
                                    category: CleanerCategory::DevGlobal,
                                    risk: broomie_cleaners::RiskLevel::Safe,
                                    method: broomie_cleaners::CleanMethod::FileDelete,
                                    selected_by_default: true,
                                    requires_elevation: None,
                                    active_pids: Vec::new(),
                                    activity: None,
                                    guard_process_names: vec![
                                        "go".to_string(),
                                        "gopls".to_string(),
                                    ],
                                    guard_app_label: Some("Go".to_string()),
                                    notes: Some(
                                        "Cleaned verified Go build cache via SafetyGuard fallback after `go` shim/binary failed".to_string(),
                                    ),
                                };
                                match guard_clone.execute_clean(
                                    &[fallback_item],
                                    mode,
                                    false,
                                    inspector_clone.as_ref(),
                                    storage.as_deref(),
                                    &cancel_bg,
                                ) {
                                    Ok(fallback_summary) => {
                                        if let Some(out) = fallback_summary.outcomes.into_iter().next()
                                        {
                                            outcomes.push(out);
                                        }
                                    }
                                    Err(BroomieError::Cancelled) => {
                                        return Err(BroomieError::Cancelled);
                                    }
                                    Err(fallback_err) => {
                                        outcomes.push(CleanItemOutcome {
                                            item_id: step.item_id,
                                            path: step.measure_path,
                                            size_bytes: 0,
                                            outcome: "Failed".to_string(),
                                            error: Some(fallback_err.to_string()),
                                        });
                                    }
                                }
                            }
                            Err(err) => {
                                let sanitized =
                                    crate::safety::sanitize_cli_shim_error(&step.program, err);
                                let err_msg = sanitized.to_string();
                                if let Some(db) = storage.as_deref()
                                    && let Err(aerr) = db.record_audit(&AuditRecord {
                                        id: None,
                                        session_id: session_id.clone(),
                                        timestamp: Utc::now(),
                                        cleaner_id: "dev.hygiene_sweep".to_string(),
                                        path: step.measure_path.to_string_lossy().into_owned(),
                                        size_bytes: 0,
                                        deletion_mode: format!("{mode:?}"),
                                        risk_level: "Safe".to_string(),
                                        outcome: "Failed".to_string(),
                                        error_msg: Some(err_msg.clone()),
                                    })
                                {
                                    tracing::warn!(%aerr, "failed to record failed hygiene CLI audit");
                                }
                                outcomes.push(CleanItemOutcome {
                                    item_id: step.item_id,
                                    path: step.measure_path,
                                    size_bytes: 0,
                                    outcome: "Failed".to_string(),
                                    error: Some(err_msg),
                                });
                            }
                        }
                    }
                    Ok(outcomes)
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("dev cache sweep CLI join error: {e}"))
                })??;

                for outcome in cli_outcomes {
                    match outcome.outcome.as_str() {
                        "Skipped" => file_summary.skipped_count += 1,
                        "Failed" => file_summary.failed_count += 1,
                        _ => {
                            file_summary.succeeded_count += 1;
                            file_summary.freed_bytes =
                                file_summary.freed_bytes.saturating_add(outcome.size_bytes);
                        }
                    }
                    file_summary.outcomes.push(outcome);
                }
            }

            file_summary
        } else {
            let selected = select_hygiene_items(&scanned, &hygiene_profile);
            self.run_clean_with_progress(selected, mode, false, &events, &cancel)
                .await?
        };

        if mode != DeletionMode::DryRun {
            self.invalidate_disk_scan_metrics();
            let rec = HygieneRunRecord {
                profile_name: profile_name.clone(),
                last_run_at: Utc::now().to_rfc3339(),
                mode,
                succeeded_count: summary.succeeded_count,
                skipped_count: summary.skipped_count,
                failed_count: summary.failed_count,
                freed_bytes: summary.freed_bytes,
                last_deferred_at: None,
                last_deferred_reason: None,
            };
            if let Err(err) = record_hygiene_run(&self.paths, &rec) {
                tracing::warn!(%err, "failed to persist hygiene run timestamp record");
            }
        }
        summary.mode = mode;
        Self::emit(
            &events,
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_hygiene_timer_status(
        &self,
        profile_name: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let runner = self.timer_runner.clone();
        let name_for_task = profile_name.clone();
        let status = tokio::task::spawn_blocking(move || {
            hygiene_timer_status_with_runner(&profile, &paths, &name_for_task, runner.as_ref())
        })
        .await
        .map_err(|e| BroomieError::Other(format!("hygiene timer status join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::HygieneTimerUpdated {
                profile_name,
                status,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_install_hygiene_timer(
        &self,
        profile_name: String,
        interval_hours: Option<u64>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        validate_hygiene_profile_name(&profile_name)?;
        let cfg = self.read_config();
        let hours = match interval_hours {
            Some(h) => h.max(1),
            None => cfg
                .hygiene_profiles
                .iter()
                .find(|p| p.name == profile_name)
                .map(|p| p.interval_hours.max(1))
                .ok_or_else(|| {
                    BroomieError::NotFound(format!("hygiene profile `{profile_name}` not found"))
                })?,
        };
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let runner = self.timer_runner.clone();
        let name_for_task = profile_name.clone();
        let exe = resolve_cli_exe_or_current();
        let status = tokio::task::spawn_blocking(move || {
            install_hygiene_timer_with_runner(
                &profile,
                &paths,
                &name_for_task,
                hours,
                &exe,
                runner.as_ref(),
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("install hygiene timer join error: {e}")))??;

        {
            let _save_guard = self.config_save_lock.lock().await;
            let mut updated_cfg = self.read_config();
            if let Some(prof) = updated_cfg
                .hygiene_profiles
                .iter_mut()
                .find(|p| p.name == profile_name)
            {
                prof.enabled = true;
                prof.interval_hours = hours;
                self.write_config(updated_cfg.clone());
                let paths = self.paths.clone();
                let save_res = tokio::task::spawn_blocking(move || updated_cfg.save(&paths))
                    .await
                    .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))
                    .and_then(|res| res);
                if let Err(err) = save_res {
                    tracing::warn!(%err, "failed to persist enabled hygiene profile config");
                }
            }
        }

        Self::emit(
            &events,
            CoreEvent::HygieneTimerUpdated {
                profile_name,
                status,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_uninstall_hygiene_timer(
        &self,
        profile_name: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let runner = self.timer_runner.clone();
        let name_for_task = profile_name.clone();
        let status = tokio::task::spawn_blocking(move || {
            uninstall_hygiene_timer_with_runner(&profile, &paths, &name_for_task, runner.as_ref())
        })
        .await
        .map_err(|e| BroomieError::Other(format!("uninstall hygiene timer join error: {e}")))??;

        {
            let _save_guard = self.config_save_lock.lock().await;
            let mut updated_cfg = self.read_config();
            if let Some(prof) = updated_cfg
                .hygiene_profiles
                .iter_mut()
                .find(|p| p.name == profile_name)
            {
                prof.enabled = false;
                self.write_config(updated_cfg.clone());
                let paths = self.paths.clone();
                let save_res = tokio::task::spawn_blocking(move || updated_cfg.save(&paths))
                    .await
                    .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))
                    .and_then(|res| res);
                if let Err(err) = save_res {
                    tracing::warn!(%err, "failed to persist disabled hygiene profile config");
                }
            }
        }

        Self::emit(
            &events,
            CoreEvent::HygieneTimerUpdated {
                profile_name,
                status,
            },
        )
        .await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn cmd_set_hygiene_schedule(
        &self,
        profile_name: String,
        enabled: bool,
        interval_hours: u64,
        stale_days: Option<u64>,
        run_hour: Option<u8>,
        run_weekday: Option<u8>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        validate_hygiene_profile_name(&profile_name)?;
        let hours = interval_hours.max(1);
        let resolved_stale = stale_days.map(|d| d.max(1));
        let normalized_hour = run_hour.map(|h| h % 24);
        let normalized_weekday = run_weekday.map(|d| d.clamp(1, 7));

        {
            let cfg = self.read_config();
            if !cfg.hygiene_profiles.iter().any(|p| p.name == profile_name) {
                return Err(BroomieError::NotFound(format!(
                    "hygiene profile `{profile_name}` not found"
                )));
            }
        }

        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let runner = self.timer_runner.clone();
        let name_for_task = profile_name.clone();
        let exe = resolve_cli_exe_or_current();
        let spec = HygieneScheduleSpec {
            interval_hours: hours,
            run_hour: normalized_hour,
            run_weekday: normalized_weekday,
        };
        let status = tokio::task::spawn_blocking(move || {
            if enabled {
                install_hygiene_timer_with_spec_and_runner(
                    &profile,
                    &paths,
                    &name_for_task,
                    spec,
                    &exe,
                    runner.as_ref(),
                )
            } else {
                uninstall_hygiene_timer_with_runner(
                    &profile,
                    &paths,
                    &name_for_task,
                    runner.as_ref(),
                )
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("set hygiene schedule join error: {e}")))??;

        let saved_cfg = {
            let _save_guard = self.config_save_lock.lock().await;
            let mut updated_cfg = self.read_config();
            if let Some(prof) = updated_cfg
                .hygiene_profiles
                .iter_mut()
                .find(|p| p.name == profile_name)
            {
                prof.enabled = enabled;
                prof.interval_hours = hours;
                prof.run_hour = normalized_hour;
                prof.run_weekday = normalized_weekday;
                if let Some(d) = resolved_stale {
                    prof.stale_days = Some(d);
                }
            }
            let cfg_to_save = updated_cfg.clone();
            let paths = self.paths.clone();
            tokio::task::spawn_blocking(move || cfg_to_save.save(&paths))
                .await
                .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))??;
            self.write_config(updated_cfg.clone());
            updated_cfg
        };

        Self::emit(&events, CoreEvent::ConfigUpdated(Box::new(saved_cfg))).await;
        Self::emit(
            &events,
            CoreEvent::HygieneTimerUpdated {
                profile_name,
                status,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_set_hygiene_profile_categories(
        &self,
        profile_name: String,
        categories: Vec<CleanerCategory>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        validate_hygiene_profile_name(&profile_name)?;
        let normalized = crate::config::normalize_hygiene_categories(&categories)?;

        let saved_cfg = {
            let _save_guard = self.config_save_lock.lock().await;
            let mut updated_cfg = self.read_config();
            let prof = updated_cfg
                .hygiene_profiles
                .iter_mut()
                .find(|p| p.name == profile_name)
                .ok_or_else(|| {
                    BroomieError::NotFound(format!("hygiene profile `{profile_name}` not found"))
                })?;
            prof.categories = normalized;
            let cfg_to_save = updated_cfg.clone();
            let paths = self.paths.clone();
            tokio::task::spawn_blocking(move || cfg_to_save.save(&paths))
                .await
                .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))??;
            self.write_config(updated_cfg.clone());
            updated_cfg
        };

        Self::emit(&events, CoreEvent::ConfigUpdated(Box::new(saved_cfg))).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_external_volume(
        &self,
        root: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let started = Instant::now();
        let root_for_task = root.clone();
        let cancel_bg = cancel.clone();
        let items =
            tokio::task::spawn_blocking(move || scan_external_volume(&root_for_task, &cancel_bg))
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("external volume scan join error: {e}"))
                })??;
        let total_bytes = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let duration_ms = started.elapsed().as_millis() as u64;
        Self::emit(
            &events,
            CoreEvent::ExternalVolumeScanned {
                root,
                items,
                total_bytes,
                duration_ms,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_scan_cloud_storage(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let cancel_bg = cancel.clone();
        let summary =
            tokio::task::spawn_blocking(move || scan_cloud_storage_summary(&paths, &cancel_bg))
                .await
                .map_err(|e| BroomieError::Other(format!("scan cloud storage join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::CloudStorageReady(Box::new(summary))).await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_browser_domain_storage(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let allowlist = cfg.whitelist_domains;
        let cancel_bg = cancel.clone();
        let entries = tokio::task::spawn_blocking(move || {
            inspect_browser_domain_storage_with_cancel(&paths, &allowlist, &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("inspect browser domains join error: {e}")))??;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::BrowserDomainStorageReady(entries)).await;
        Ok(())
    }

    pub(super) async fn cmd_generate_cleanup_plan(
        &self,
        profile: ScanProfile,
        deletion_mode: DeletionMode,
        filter: Option<ScanFilter>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cfg = self.read_config();
        let (effective_filter, scan_home_projects) = Self::scan_params(profile, filter);
        let effective_excludes = merge_whitelist_excludes(&self.paths, &cfg.excludes);
        let items = {
            let ctx = ScanContext {
                profile: &self.profile,
                paths: &self.paths,
                inspector: self.inspector.as_ref(),
                idle_days_threshold: cfg.idle_days,
                excludes: &effective_excludes,
                whitelist_domains: &cfg.whitelist_domains,
                scan_home_projects,
                include_recent_projects: false,
                progress_tx: None,
            };
            self.registry
                .scan_all(&ctx, &effective_filter, &cancel)
                .await?
        };
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let plan = build_cleanup_plan(profile, deletion_mode, items)?;
        Self::emit(&events, CoreEvent::CleanupPlanReady(Box::new(plan))).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_ai_models(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let cancel_bg = cancel.clone();
        let inventory = tokio::task::spawn_blocking(move || scan_ai_models(&paths, &cancel_bg))
            .await
            .map_err(|e| BroomieError::Other(format!("scan AI models join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::AiModelsReady(Box::new(inventory))).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_agent_storage(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let inspector = self.inspector.clone();
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || {
            scan_agent_storage_with_inspector(&paths, inspector.as_ref(), &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("scan agent storage join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::AgentStorageReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_git_hygiene(
        &self,
        roots: Vec<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let effective_roots = if roots.is_empty() {
            vec![self.paths.home.clone()]
        } else {
            roots
        };
        let home_dir = self.paths.home.clone();
        let inspector = std::sync::Arc::clone(&self.inspector);
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || {
            let processes = inspector.list_processes().unwrap_or_default();
            scan_git_hygiene_with_processes(
                &effective_roots,
                Some(&home_dir),
                &processes,
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("scan git hygiene join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::GitHygieneReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_optimize_git_repos(
        &self,
        targets: Vec<GitRepoOptimizeRequest>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let guard = self.guard.clone();
        let inspector = std::sync::Arc::clone(&self.inspector);
        let storage = self.storage_arc();
        let cancel_bg = cancel.clone();

        let summary = tokio::task::spawn_blocking(move || -> Result<GitOptimizeSummary, BroomieError> {
            let mut summary = GitOptimizeSummary {
                dry_run,
                ..Default::default()
            };
            let mut seen = HashSet::new();
            let session_id = format!("git-opt-{}", Utc::now().timestamp_millis());
            let mut pending_audits = Vec::new();

            for req in targets {
                if cancel_bg.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                let validated_root = validate_git_optimize_root(&req.repo_root, &guard);
                let dedup_key = validated_root
                    .as_ref()
                    .map_or_else(|_| req.repo_root.clone(), Clone::clone);
                if !seen.insert(dedup_key) {
                    continue;
                }
                summary.attempted += 1;

                let canonical_root = match validated_root {
                    Ok(path) => path,
                    Err(err_msg) => {
                        summary.failed += 1;
                        summary.outcomes.push(GitRepoOptimizeOutcome {
                            repo_root: req.repo_root,
                            preset: req.preset,
                            succeeded: false,
                            skipped_reason: None,
                            error: Some(err_msg),
                            before_git_bytes: 0,
                            after_git_bytes: 0,
                            reclaimed_bytes: 0,
                            loose_before: 0,
                            loose_after: 0,
                            commands_run: Vec::new(),
                        });
                        continue;
                    }
                };

                let processes = inspector.list_processes().unwrap_or_default();
                let Some(before_info) =
                    inspect_single_git_repo(&canonical_root, &processes, &cancel_bg)
                else {
                    summary.failed += 1;
                    summary.outcomes.push(GitRepoOptimizeOutcome {
                        repo_root: req.repo_root,
                        preset: req.preset,
                        succeeded: false,
                        skipped_reason: None,
                        error: Some("failed to inspect `.git` repository metadata".to_string()),
                        before_git_bytes: 0,
                        after_git_bytes: 0,
                        reclaimed_bytes: 0,
                        loose_before: 0,
                        loose_after: 0,
                        commands_run: Vec::new(),
                    });
                    continue;
                };

                let before_git_bytes = before_info.git_dir_bytes;
                let loose_before = before_info.loose_objects_estimate;
                summary.total_before_bytes =
                    summary.total_before_bytes.saturating_add(before_git_bytes);

                if before_info.has_active_lock || !before_info.active_git_pids.is_empty() {
                    let reason = if before_info.has_active_lock {
                        "Active `.git` lock or merge/rebase state detected; skipping safe optimization"
                            .to_string()
                    } else {
                        format!(
                            "Active git process(es) {:?} detected in repository; skipping optimization",
                            before_info.active_git_pids
                        )
                    };
                    summary.skipped += 1;
                    summary.total_after_bytes =
                        summary.total_after_bytes.saturating_add(before_git_bytes);
                    summary.outcomes.push(GitRepoOptimizeOutcome {
                        repo_root: req.repo_root,
                        preset: req.preset,
                        succeeded: false,
                        skipped_reason: Some(reason),
                        error: None,
                        before_git_bytes,
                        after_git_bytes: before_git_bytes,
                        reclaimed_bytes: 0,
                        loose_before,
                        loose_after: loose_before,
                        commands_run: Vec::new(),
                    });
                    continue;
                }

                let planned_cmds = plan_git_repo_optimize_commands(&before_info, req.preset);
                let mut validation_error = None;
                for cmd_args in &planned_cmds {
                    if let Err(err) = crate::safety::validate_git_optimize_args(
                        &guard,
                        Some(&canonical_root),
                        cmd_args,
                    ) {
                        validation_error = Some(err.to_string());
                        break;
                    }
                }
                if let Some(err_msg) = validation_error {
                    summary.failed += 1;
                    summary.total_after_bytes =
                        summary.total_after_bytes.saturating_add(before_git_bytes);
                    summary.outcomes.push(GitRepoOptimizeOutcome {
                        repo_root: req.repo_root,
                        preset: req.preset,
                        succeeded: false,
                        skipped_reason: None,
                        error: Some(err_msg),
                        before_git_bytes,
                        after_git_bytes: before_git_bytes,
                        reclaimed_bytes: 0,
                        loose_before,
                        loose_after: loose_before,
                        commands_run: Vec::new(),
                    });
                    continue;
                }

                let commands_run: Vec<String> = planned_cmds
                    .iter()
                    .map(|a| format!("git {}", a.join(" ")))
                    .collect();

                if dry_run {
                    let est_reclaim = before_info.garbage_bytes;
                    let after_git_bytes = before_git_bytes.saturating_sub(est_reclaim);
                    summary.succeeded += 1;
                    summary.total_after_bytes =
                        summary.total_after_bytes.saturating_add(after_git_bytes);
                    summary.total_reclaimed_bytes =
                        summary.total_reclaimed_bytes.saturating_add(est_reclaim);
                    summary.outcomes.push(GitRepoOptimizeOutcome {
                        repo_root: req.repo_root,
                        preset: req.preset,
                        succeeded: true,
                        skipped_reason: None,
                        error: None,
                        before_git_bytes,
                        after_git_bytes,
                        reclaimed_bytes: est_reclaim,
                        loose_before,
                        loose_after: loose_before,
                        commands_run,
                    });
                    continue;
                }

                let mut exec_error = None;
                let mut completed_cmds = Vec::new();
                for (idx, cmd_args) in planned_cmds.iter().enumerate() {
                    if cancel_bg.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    match crate::safety::run_bounded_cli_command(
                        "git",
                        cmd_args,
                        crate::safety::DEFAULT_CLI_TIMEOUT,
                        Some(&canonical_root),
                        &cancel_bg,
                    ) {
                        Ok(_) => completed_cmds.push(commands_run[idx].clone()),
                        Err(err) => {
                            exec_error = Some(err.to_string());
                            break;
                        }
                    }
                }

                let after_info =
                    inspect_single_git_repo(&canonical_root, &[], &cancel_bg);
                let after_git_bytes = after_info
                    .as_ref()
                    .map(|i| i.git_dir_bytes)
                    .unwrap_or(before_git_bytes);
                let loose_after = after_info
                    .as_ref()
                    .map(|i| i.loose_objects_estimate)
                    .unwrap_or(loose_before);
                let reclaimed_bytes = before_git_bytes.saturating_sub(after_git_bytes);
                let succeeded = exec_error.is_none();

                if succeeded {
                    summary.succeeded += 1;
                } else {
                    summary.failed += 1;
                }
                summary.total_after_bytes =
                    summary.total_after_bytes.saturating_add(after_git_bytes);
                summary.total_reclaimed_bytes = summary
                    .total_reclaimed_bytes
                    .saturating_add(reclaimed_bytes);

                pending_audits.push(AuditRecord {
                    id: None,
                    session_id: session_id.clone(),
                    timestamp: Utc::now(),
                    cleaner_id: "dev.git_optimize".to_string(),
                    path: req.repo_root.to_string_lossy().into_owned(),
                    size_bytes: reclaimed_bytes,
                    deletion_mode: format!("{:?}", req.preset),
                    risk_level: "Safe".to_string(),
                    outcome: if succeeded { "Optimized" } else { "Failed" }.to_string(),
                    error_msg: exec_error.clone(),
                });

                summary.outcomes.push(GitRepoOptimizeOutcome {
                    repo_root: req.repo_root,
                    preset: req.preset,
                    succeeded,
                    skipped_reason: None,
                    error: exec_error,
                    before_git_bytes,
                    after_git_bytes,
                    reclaimed_bytes,
                    loose_before,
                    loose_after,
                    commands_run: if completed_cmds.is_empty() {
                        commands_run
                    } else {
                        completed_cmds
                    },
                });
            }

            if !dry_run && let Some(db) = &storage {
                for rec in &pending_audits {
                    if let Err(err) = db.record_audit(rec) {
                        tracing::debug!(%err, path = %rec.path, "failed recording git optimize audit entry");
                    }
                }
            }

            Ok(summary)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("optimize git repos join error: {e}")))??;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::GitReposOptimized(summary)).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_dev_infra(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let cancel_bg = cancel.clone();
        let blocking_fut = async move {
            tokio::task::spawn_blocking(move || {
                let xcode = scan_xcode_inventory(&paths, &cancel_bg);
                let android_gradle = scan_android_gradle_inventory(&paths, &cancel_bg);
                let toolchains = scan_toolchains_inventory(&paths, &cancel_bg);
                let vm_disks = scan_vm_disk_inventory(&paths);
                (xcode, android_gradle, toolchains, vm_disks)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("scan dev infra join error: {e}")))
        };
        let containers_fut = async {
            probe_container_inventory(&self.profile, &cancel)
                .await
                .map_err(BroomieError::from)
        };
        let ((xcode, android_gradle, toolchains, vm_disks), containers) =
            tokio::try_join!(blocking_fut, containers_fut)?;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let inventory = DevInfraInventory {
            xcode,
            android_gradle,
            toolchains,
            containers,
            vm_disks,
        };
        Self::emit(&events, CoreEvent::DevInfraReady(Box::new(inventory))).await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_file_metadata(
        &self,
        path: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            Ok(inspect_file_metadata(&path)?)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("inspect file metadata join error: {e}")))??;
        Self::emit(&events, CoreEvent::FileMetadataReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_scrub_file_metadata(
        &self,
        paths: Vec<PathBuf>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let guard = self.guard.clone();
        let storage = self.storage_arc();
        let cancel_bg = cancel.clone();
        let results = tokio::task::spawn_blocking(move || -> Result<Vec<_>, BroomieError> {
            // Fail-closed pre-validation of all targets before scrubbing any file.
            for path in &paths {
                if cancel_bg.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                guard.validate_path(path, None)?;
                let meta = std::fs::symlink_metadata(path).map_err(|source| SafetyError::Io {
                    path: path.clone(),
                    source,
                })?;
                if meta.file_type().is_symlink() {
                    return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                        path: path.clone(),
                        reason: "symlinks cannot be metadata-scrubbed".to_string(),
                    }));
                }
                if !meta.is_file() {
                    return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                        path: path.clone(),
                        reason: "metadata scrub target must be a regular file".to_string(),
                    }));
                }
            }

            let mut out = Vec::with_capacity(paths.len());
            for path in &paths {
                if cancel_bg.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                out.push(scrub_file_metadata(path, dry_run)?);
            }

            if !dry_run
                && let Some(db) = storage.as_deref()
                && !out.is_empty()
            {
                let session_id = format!("metadata-scrub-{}", Utc::now().timestamp_millis());
                let audits: Vec<AuditRecord> = out
                    .iter()
                    .map(|r| AuditRecord {
                        id: None,
                        session_id: session_id.clone(),
                        timestamp: Utc::now(),
                        cleaner_id: "privacy.metadata_scrub".to_string(),
                        path: r.path.to_string_lossy().into_owned(),
                        size_bytes: r.bytes_before.saturating_sub(r.bytes_after),
                        deletion_mode: "MetadataScrub".to_string(),
                        risk_level: "Safe".to_string(),
                        outcome: if r.scrubbed {
                            "Scrubbed".to_string()
                        } else {
                            "Skipped".to_string()
                        },
                        error_msg: if r.scrubbed {
                            None
                        } else {
                            Some(r.note.clone())
                        },
                    })
                    .collect();
                db.record_audits_batch(&audits)?;
            }

            Ok(out)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("scrub file metadata join error: {e}")))??;

        Self::emit(&events, CoreEvent::MetadataScrubCompleted(results)).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_os_traces(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let entries = tokio::task::spawn_blocking(move || scan_os_activity_traces(&paths))
            .await
            .map_err(|e| BroomieError::Other(format!("scan OS traces join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::OsTracesReady(entries)).await;
        Ok(())
    }
}

/// Resolves the CLI executable to register in services/timers/autostart entries, mapping a
/// `broomie-gui` host binary to its sibling `broomie` CLI when available.
pub(super) fn resolve_cli_exe_or_current() -> PathBuf {
    let current = crate::daemon::startup_exe();
    if current
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("broomie-gui"))
        && let Ok(cli) = crate::daemon::resolve_daemon_spawn_exe_with(
            crate::daemon::ClientKind::Gui,
            None,
            &current,
            std::env::var_os("PATH").as_deref(),
        )
    {
        return cli;
    }
    current
}

fn collect_rust_roots_with_active_pids(items: &[CleanItem]) -> Vec<(PathBuf, Vec<u32>)> {
    let mut active_by_root: HashMap<PathBuf, Vec<u32>> = HashMap::new();
    let mut roots = HashSet::new();

    for item in items {
        if item.category != CleanerCategory::DevProject {
            continue;
        }
        let mut candidates: Vec<&Path> = Vec::new();
        if item.path.file_name().and_then(|n| n.to_str()) == Some("target")
            && let Some(parent) = item.path.parent()
        {
            candidates.push(parent);
        }
        if let Some(ref allowed) = item.allowed_root {
            candidates.push(allowed.as_path());
        }
        for root in candidates {
            if root.join("Cargo.toml").is_file() {
                let root_buf = root.to_path_buf();
                roots.insert(root_buf.clone());
                if !item.active_pids.is_empty() {
                    let entry = active_by_root.entry(root_buf).or_default();
                    for &pid in &item.active_pids {
                        if !entry.contains(&pid) {
                            entry.push(pid);
                        }
                    }
                }
            }
        }
    }

    let mut out: Vec<(PathBuf, Vec<u32>)> = roots
        .into_iter()
        .map(|root| {
            let pids = active_by_root.remove(&root).unwrap_or_default();
            (root, pids)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn validate_git_optimize_root(
    repo_root: &Path,
    guard: &crate::safety::SafetyGuard,
) -> Result<PathBuf, String> {
    if !repo_root.is_absolute()
        || repo_root
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || guard.is_protected_path(repo_root)
    {
        return Err("invalid or protected repository root".to_string());
    }
    let root_meta = std::fs::symlink_metadata(repo_root)
        .map_err(|_| "target directory is not a valid Git repository".to_string())?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err("refusing symlinked or non-directory repository root".to_string());
    }
    let canonical_root = std::fs::canonicalize(repo_root)
        .map_err(|_| "target directory is not a valid Git repository".to_string())?;
    if guard.is_protected_path(&canonical_root) {
        return Err("invalid or protected repository root".to_string());
    }
    let git_dir = canonical_root.join(".git");
    let git_meta = std::fs::symlink_metadata(&git_dir)
        .map_err(|_| "target directory is not a valid Git repository".to_string())?;
    if git_meta.file_type().is_symlink() || !git_meta.is_dir() {
        return Err("refusing symlinked or non-directory `.git` metadata".to_string());
    }
    let canonical_git = std::fs::canonicalize(&git_dir)
        .map_err(|_| "target directory is not a valid Git repository".to_string())?;
    if !canonical_git.starts_with(&canonical_root) {
        return Err("refusing `.git` metadata escaping repository root".to_string());
    }
    if is_read_only_filesystem(&canonical_root) || is_read_only_filesystem(&canonical_git) {
        return Err("repository resides on a read-only filesystem".to_string());
    }
    Ok(canonical_root)
}

pub(crate) fn compute_scan_totals(items: &[CleanItem]) -> (u64, u64) {
    let mut covered_ids: HashSet<String> = HashSet::new();
    for item in items {
        if is_docker_system_prune_item(&item.id) {
            for id in conflicting_prune_ids_for(&item.id) {
                covered_ids.insert(id);
            }
        }
    }

    let total_bytes = items
        .iter()
        .filter(|i| !covered_ids.contains(i.id.as_str()))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let selected_bytes = items
        .iter()
        .filter(|i| i.selected_by_default && !covered_ids.contains(i.id.as_str()))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    (total_bytes, selected_bytes)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use broomie_platform::{OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
    use tempfile::TempDir;

    use super::*;
    use crate::config::BroomieConfig;
    use crate::engine::CachedDiskScanMetrics;
    use crate::hygiene::HygieneProfile;

    fn test_backend_with_cached_metrics(tmp: &TempDir) -> RealCoreBackend {
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home.clone());
        let profile = PlatformProfile {
            os: OsKind::Linux(broomie_platform::LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "scan-clean-unit".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let mut cfg = BroomieConfig::default();
        cfg.hygiene_profiles.push(HygieneProfile {
            name: "unit-safe".to_string(),
            description: "Unit test safe profile".to_string(),
            enabled: true,
            interval_hours: 24,
            categories: vec![CleanerCategory::System],
            max_bytes_per_run: None,
            dry_run_only: false,
            permanent_delete: false,
            stale_days: None,
            run_hour: None,
            run_weekday: None,
        });
        let backend = RealCoreBackend::with_context(profile, paths, cfg, None).expect("backend");
        *backend.last_disk_scan_metrics.lock().expect("metrics lock") =
            Some(CachedDiskScanMetrics {
                root: home,
                captured_at: Instant::now(),
                scanned_bytes: 1234,
                cloud_apparent_bytes: 0,
                permission_denied_count: 0,
            });
        backend
    }

    #[tokio::test]
    async fn smart_care_and_hygiene_live_clean_invalidate_disk_scan_metrics() {
        let tmp = TempDir::new().expect("tempdir");
        let backend = test_backend_with_cached_metrics(&tmp);
        let cancel = CancellationToken::new();

        // Dry-run preserves cached disk scan metrics.
        let (tx, _rx) = mpsc::channel(16);
        backend
            .cmd_apply_smart_care_safe(Vec::new(), true, tx, cancel.clone())
            .await
            .expect("smart care dry-run");
        assert!(
            backend
                .last_disk_scan_metrics
                .lock()
                .expect("metrics lock")
                .is_some()
        );

        // Live Smart Care invalidates cached disk scan metrics.
        let (tx, _rx) = mpsc::channel(16);
        backend
            .cmd_apply_smart_care_safe(Vec::new(), false, tx, cancel.clone())
            .await
            .expect("smart care live");
        assert!(
            backend
                .last_disk_scan_metrics
                .lock()
                .expect("metrics lock")
                .is_none()
        );

        // Re-populate cache; Hygiene Profile dry-run preserves, live run invalidates.
        *backend.last_disk_scan_metrics.lock().expect("metrics lock") =
            Some(CachedDiskScanMetrics {
                root: tmp.path().join("home"),
                captured_at: Instant::now(),
                scanned_bytes: 5678,
                cloud_apparent_bytes: 0,
                permission_denied_count: 0,
            });

        let (tx, _rx) = mpsc::channel(16);
        backend
            .cmd_run_hygiene_profile("unit-safe".to_string(), true, false, tx, cancel.clone())
            .await
            .expect("hygiene dry-run");
        assert!(
            backend
                .last_disk_scan_metrics
                .lock()
                .expect("metrics lock")
                .is_some()
        );

        let (tx, _rx) = mpsc::channel(16);
        backend
            .cmd_run_hygiene_profile("unit-safe".to_string(), false, false, tx, cancel)
            .await
            .expect("hygiene live");
        assert!(
            backend
                .last_disk_scan_metrics
                .lock()
                .expect("metrics lock")
                .is_none()
        );
    }
}
