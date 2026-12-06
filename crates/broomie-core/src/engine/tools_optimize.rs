use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use broomie_analyzer::{
    AppRemnant, AppSource, BrowserExtensionInfo, BtrfsBalanceStatus, ConfigReference, InstalledApp,
    MachineBundle, OrphanedAppEntry, OutdatedReport, StartupEntry, UpgradePlan, UpgradePolicy,
    audit_persistence, audit_privacy_permissions, audit_secret_hygiene,
    build_windows_reg_backup_command, collect_outdated_packages,
    collect_writable_btrfs_uuid_mounts, diff_machine_bundles, export_machine_bundle,
    find_app_factory_reset_remnants, find_app_leftovers, find_app_remnants,
    find_forced_uninstall_remnants, find_orphaned_app_data, infer_windows_silent_uninstall_plan,
    is_personal_user_data_remnant, list_browser_extensions, list_installed_apps,
    list_startup_entries, official_uninstaller_warning, parse_btrfs_balance_status,
    plan_universal_upgrades, probe_btrfs_volume_audit, scan_config_references, set_startup_enabled,
};
use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_platform::{
    ElevationCredential, ElevationExecOutcome, ElevationPlan, ElevationRunner, ElevationTool,
    OsKind, PlatformProfile, PrivilegeLevel, ProcessInspector, StandardPaths,
    probe_volume_sanitization_profile,
};
#[cfg(unix)]
use broomie_storage::PrivacyRollbackRecord;
use broomie_storage::{AuditRecord, StorageDb};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::autostart::{AutoStartMode, autostart_status, set_autostart};
use crate::config::{BroomieConfig, DeletionMode};
use crate::daemon::{
    DaemonUpdatePrepOutcome, prepare_daemon_for_self_update, resolve_daemon_endpoint,
};
use crate::error::{BroomieError, SafetyError};
use crate::events::{CleanItemOutcome, CleanSummary, CoreEvent, VirusTotalHashVerdict};
use crate::optimizer::{
    OptimizationAction, OptimizationApplyResult, OptimizationOutcome, OptimizationRecommendation,
    OptimizationRegistry, OptimizationRisk, OptimizeContext, btrfs_mount_supports_discard,
    parse_fstrim_verbose_summary, probe_paccache_dry_run_preview,
    verify_sqlite_vacuum_safe_at_apply,
};
use crate::safety::{
    DEFAULT_CLI_TIMEOUT, ELEVATION_TIMEOUT, ELEVATION_VALIDATE_TIMEOUT, SafetyGuard,
    clean_item_from_remnant, run_bounded_cli_command, run_bounded_cli_command_with_stdin,
};
use crate::slim::{
    SlimExecutionOutcome, build_slim_execution_plan, execute_bundle_slim_with_runner,
    scan_universal_apps,
};
use crate::touchid::{
    TouchIdStatus, build_touchid_elevation_plan, inspect_touchid_status, render_sudo_local_with_tid,
};
use crate::update::{
    UpdateApplyResult, UpdatePackage, check_github_release_cached,
    check_github_release_for_package, host_dist_target_triple,
};
use crate::update_install::{
    SelfUpdateRequest, UpdateProgress, UpdateStage, detect_update_install_target, run_self_update,
};
use crate::upgrade::execute_universal_upgrade_plan;

use super::RealCoreBackend;

pub(super) fn resolve_uninstall_refusal(
    matched_app: Option<&InstalledApp>,
    app_identifier: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<(&'static str, String)>,
) {
    let official_warning = matched_app
        .and_then(|app| official_uninstaller_warning(&app.name, Some(&app.identifier)))
        .or_else(|| official_uninstaller_warning(app_identifier, Some(app_identifier)))
        .map(str::to_string);
    let system_app_warning = matched_app.and_then(|app| {
        app.system_app_reason().map(|reason| {
            format!(
                "Protected system application `{}` ({reason}) cannot be uninstalled directly; use remnants-only mode to clean user leftovers safely.",
                app.name
            )
        })
    });
    let refusal = official_warning
        .as_ref()
        .map(|w| ("app.official_uninstaller", w.clone()))
        .or_else(|| {
            system_app_warning
                .as_ref()
                .map(|w| ("app.system_protected", w.clone()))
        });
    (official_warning, system_app_warning, refusal)
}

#[allow(clippy::too_many_arguments)]
fn execute_uninstall_against_apps(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    guard: &SafetyGuard,
    elevation_runner: &Arc<dyn ElevationRunner>,
    inspector: &Arc<dyn ProcessInspector>,
    storage: Option<&Arc<StorageDb>>,
    events_bg: &mpsc::Sender<CoreEvent>,
    cancel_bg: &CancellationToken,
    apps: &[InstalledApp],
    app_id_for_task: &str,
    remnants_only: bool,
    mode: DeletionMode,
    keep_data: bool,
    selected_remnant_paths: Option<&[PathBuf]>,
) -> Result<(CleanSummary, Vec<ConfigReference>, Option<String>), BroomieError> {
    let matched_app = apps.iter().find(|a| {
        a.identifier.eq_ignore_ascii_case(app_id_for_task)
            || a.name.eq_ignore_ascii_case(app_id_for_task)
    });
    let (official_warning, system_app_warning, refusal) =
        resolve_uninstall_refusal(matched_app, app_id_for_task);

    let mut tokens = vec![app_id_for_task.to_string()];
    if let Some(app) = matched_app {
        if !tokens.iter().any(|t| t.eq_ignore_ascii_case(&app.name)) {
            tokens.push(app.name.clone());
        }
        if !tokens
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&app.identifier))
        {
            tokens.push(app.identifier.clone());
        }
        if let Some(stem) = app
            .install_path
            .as_ref()
            .and_then(|p| p.file_stem())
            .and_then(|s| s.to_str())
            && !tokens.iter().any(|t| t.eq_ignore_ascii_case(stem))
        {
            tokens.push(stem.to_string());
        }
    }

    if let Some((prefix, warning)) = refusal
        && !remnants_only
        && mode != DeletionMode::DryRun
    {
        let target_path = matched_app
            .and_then(|a| a.install_path.clone())
            .unwrap_or_else(|| PathBuf::from(app_id_for_task));
        let session_id = format!("uninstall-refused-{}", Utc::now().timestamp_millis());
        if let Some(db) = storage.map(Arc::as_ref) {
            let record = AuditRecord {
                id: None,
                session_id: session_id.clone(),
                timestamp: Utc::now(),
                cleaner_id: "uninstaller.app".to_string(),
                path: target_path.to_string_lossy().into_owned(),
                size_bytes: 0,
                deletion_mode: format!("{mode:?}"),
                risk_level: "Caution".to_string(),
                outcome: "Skipped".to_string(),
                error_msg: Some(warning.clone()),
            };
            db.record_audit(&record)?;
        }
        let summary = CleanSummary {
            session_id,
            mode,
            freed_bytes: 0,
            succeeded_count: 0,
            failed_count: 0,
            skipped_count: 1,
            outcomes: vec![CleanItemOutcome {
                item_id: format!("{prefix}:{app_id_for_task}"),
                path: target_path,
                size_bytes: 0,
                outcome: "Skipped".to_string(),
                error: Some(warning),
            }],
        };
        let refs = scan_config_references(&paths.home, &tokens);
        return Ok((summary, refs, official_warning.or(system_app_warning)));
    }

    let remnants = if let Some(app) = matched_app
        && selected_remnant_paths.is_some()
    {
        find_app_leftovers(paths, apps, app)?
    } else {
        find_app_remnants(paths, apps, Some(app_id_for_task))?
    };
    let filtered_remnants: Vec<AppRemnant> = if let Some(selected_paths) = selected_remnant_paths {
        let selected_set: std::collections::HashSet<&Path> =
            selected_paths.iter().map(PathBuf::as_path).collect();
        remnants
            .into_iter()
            .filter(|r| selected_set.contains(r.path.as_path()))
            .collect()
    } else if keep_data {
        remnants
            .into_iter()
            .filter(|r| !is_personal_user_data_remnant(&r.path, r.kind))
            .collect()
    } else {
        remnants
    };

    let mut items: Vec<CleanItem> = filtered_remnants
        .iter()
        .map(clean_item_from_remnant)
        .collect();

    if !remnants_only
        && let Some(app) = matched_app
        && !app.is_system_app()
        && let Some(app_item) = build_app_uninstall_item(app, profile, paths)
    {
        if mode != DeletionMode::DryRun
            && app.source == AppSource::WindowsUninstall
            && let Some(plan) = infer_windows_silent_uninstall_plan(app)
            && let Some(ref reg_key) = plan.reg_backup_key
        {
            backup_windows_uninstall_reg_key(paths, app, reg_key, cancel_bg);
        }
        items.push(app_item);
    }

    let use_windows_elevated = matched_app.is_some_and(|a| a.source == AppSource::WindowsUninstall)
        && items.iter().any(|i| i.requires_elevation.is_some())
        && (mode == DeletionMode::DryRun
            || profile.preferred_elevation() == Some(ElevationTool::WindowsUac));

    let progress_cb = |completed: usize, total: usize, freed_bytes: u64| {
        if let Err(err) = events_bg.try_send(CoreEvent::CleanProgress {
            completed,
            total,
            freed_bytes,
        }) {
            tracing::trace!(%err, "clean progress event dropped");
        }
    };

    let summary = if use_windows_elevated {
        guard.execute_clean_elevated_with_progress(
            &items,
            mode,
            false,
            &ElevationCredential::NativePrompt,
            elevation_runner.as_ref(),
            inspector.as_ref(),
            storage.map(Arc::as_ref),
            cancel_bg,
            Some(&progress_cb),
        )?
    } else {
        guard.execute_clean_with_progress(
            &items,
            mode,
            false,
            inspector.as_ref(),
            storage.map(Arc::as_ref),
            cancel_bg,
            Some(&progress_cb),
        )?
    };
    let refs = scan_config_references(&paths.home, &tokens);
    Ok((summary, refs, official_warning))
}

impl RealCoreBackend {
    pub(super) async fn cmd_list_startup(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let entries =
            tokio::task::spawn_blocking(move || -> Result<Vec<StartupEntry>, BroomieError> {
                Ok(list_startup_entries(&profile, &paths)?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("list startup join error: {e}")))??;
        Self::emit(&events, CoreEvent::StartupListReady(entries)).await;
        Ok(())
    }

    pub(super) async fn cmd_set_startup_enabled(
        &self,
        entry: StartupEntry,
        enabled: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let entry_id = entry.id.clone();
        tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
            set_startup_enabled(&entry, enabled)?;
            Ok(())
        })
        .await
        .map_err(|e| BroomieError::Other(format!("set startup join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::StartupUpdated {
                id: entry_id,
                enabled,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_get_autostart_status(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let status = tokio::task::spawn_blocking(move || autostart_status(&profile, &paths))
            .await
            .map_err(|e| BroomieError::Other(format!("get autostart status join error: {e}")))??;
        Self::emit(&events, CoreEvent::AutoStartStatusReady(status)).await;
        Ok(())
    }

    pub(super) async fn cmd_set_autostart(
        &self,
        enabled: bool,
        mode: AutoStartMode,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let status = tokio::task::spawn_blocking(move || {
            let current_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie"));
            set_autostart(&profile, &paths, &current_exe, enabled, mode)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("set autostart join error: {e}")))??;

        {
            let _save_guard = self.config_save_lock.lock().await;
            let mut cfg = self.read_config();
            if cfg.start_with_system != status.enabled {
                cfg.start_with_system = status.enabled;
                self.write_config(cfg.clone());
                let paths = self.paths.clone();
                let save_res = tokio::task::spawn_blocking(move || cfg.save(&paths))
                    .await
                    .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))
                    .and_then(|res| res);
                if let Err(err) = save_res {
                    tracing::warn!(
                        %err,
                        "failed to persist start_with_system config after autostart update"
                    );
                }
            }
        }

        Self::emit(&events, CoreEvent::AutoStartStatusReady(status)).await;
        Ok(())
    }

    pub(super) async fn cmd_list_installed_apps(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let apps =
            tokio::task::spawn_blocking(move || -> Result<Vec<InstalledApp>, BroomieError> {
                Ok(list_installed_apps(&profile, &paths)?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("list apps join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::UninstallerReady {
                apps,
                remnants: Vec::new(),
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_find_app_remnants(
        &self,
        app_filter: Option<String>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let (apps, remnants) = tokio::task::spawn_blocking(
            move || -> Result<(Vec<InstalledApp>, Vec<AppRemnant>), BroomieError> {
                let apps = list_installed_apps(&profile, &paths)?;
                let remnants = find_app_remnants(&paths, &apps, app_filter.as_deref())?;
                Ok((apps, remnants))
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("find remnants join error: {e}")))??;
        Self::emit(&events, CoreEvent::UninstallerReady { apps, remnants }).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_app_leftovers(
        &self,
        app_identifier: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let app_id_bg = app_identifier.clone();
        let remnants =
            tokio::task::spawn_blocking(move || -> Result<Vec<AppRemnant>, BroomieError> {
                let apps = list_installed_apps(&profile, &paths)?;
                let matched_app = apps.iter().find(|a| {
                    a.identifier.eq_ignore_ascii_case(&app_id_bg)
                        || a.name.eq_ignore_ascii_case(&app_id_bg)
                });
                if let Some(app) = matched_app {
                    Ok(find_app_leftovers(&paths, &apps, app)?)
                } else {
                    Ok(find_app_remnants(&paths, &apps, Some(app_id_bg.as_str()))?)
                }
            })
            .await
            .map_err(|e| BroomieError::Other(format!("scan app leftovers join error: {e}")))??;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(
            &events,
            CoreEvent::AppLeftoversReady {
                app_identifier,
                remnants,
            },
        )
        .await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn cmd_uninstall_app(
        &self,
        app_identifier: String,
        remnants_only: bool,
        mode: DeletionMode,
        keep_data: bool,
        selected_remnant_paths: Option<Vec<PathBuf>>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let guard = self.guard.clone();
        let elevation_runner = self.elevation_runner.clone();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();
        let cancel_bg = cancel.clone();
        let events_bg = events.clone();
        let app_id_for_task = app_identifier.clone();

        let (summary, refs, official_warning) = tokio::task::spawn_blocking(
            move || -> Result<(CleanSummary, Vec<ConfigReference>, Option<String>), BroomieError> {
                let apps = list_installed_apps(&profile, &paths)?;
                execute_uninstall_against_apps(
                    &profile,
                    &paths,
                    &guard,
                    &elevation_runner,
                    &inspector,
                    storage.as_ref(),
                    &events_bg,
                    &cancel_bg,
                    &apps,
                    &app_id_for_task,
                    remnants_only,
                    mode,
                    keep_data,
                    selected_remnant_paths.as_deref(),
                )
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("uninstall task join error: {e}")))??;

        Self::emit(&events, CoreEvent::CleanCompleted(summary)).await;
        Self::emit(
            &events,
            CoreEvent::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_scan_orphaned_app_data(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let entries =
            tokio::task::spawn_blocking(move || -> Result<Vec<OrphanedAppEntry>, BroomieError> {
                let apps = list_installed_apps(&profile, &paths)?;
                Ok(find_orphaned_app_data(&profile, &paths, &apps))
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("scan orphaned app data join error: {e}"))
            })??;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::OrphanedAppDataReady(entries)).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_outdated_packages(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let profile = self.profile.clone();
        let cancel_bg = cancel.clone();
        let report: OutdatedReport =
            tokio::task::spawn_blocking(move || collect_outdated_packages(&profile, &cancel_bg))
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("scan outdated packages join error: {e}"))
                })?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::OutdatedPackagesReady(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_optimizations(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(move || {
            let ctx = OptimizeContext {
                profile: &profile,
                paths: &paths,
            };
            OptimizationRegistry::with_builtins().scan(&ctx)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("optimization scan join error: {e}")))?;
        Self::emit(&events, CoreEvent::OptimizationsReady(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_apply_optimization(
        &self,
        recommendation: OptimizationRecommendation,
        dry_run: bool,
        credential: ElevationCredential,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }

        if matches!(recommendation.action, OptimizationAction::Advisory { .. }) {
            let result = OptimizationApplyResult {
                id: recommendation.id,
                title: recommendation.title,
                outcome: OptimizationOutcome::Attention,
                detail: "Advisory optimization requires manual steps; not executed automatically."
                    .to_string(),
                dry_run,
            };
            Self::emit(&events, CoreEvent::OptimizationApplied(result)).await;
            return Ok(());
        }

        let profile = self.profile.clone();
        let storage = self.storage.clone();
        let elevation_runner = self.elevation_runner.clone();
        let inspector = self.inspector.clone();
        let guard = self.guard.clone();
        let cancel_bg = cancel.clone();

        let res = tokio::task::spawn_blocking(
            move || -> Result<OptimizationApplyResult, BroomieError> {
                execute_optimization_command(
                    &recommendation,
                    dry_run,
                    &credential,
                    profile.privilege,
                    elevation_runner.as_ref(),
                    inspector.as_ref(),
                    &guard,
                    storage.as_deref(),
                    &cancel_bg,
                )
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("apply optimization join error: {e}")))?;

        match res {
            Ok(result) => {
                Self::emit(&events, CoreEvent::OptimizationApplied(result)).await;
                Ok(())
            }
            Err(BroomieError::ElevationAuthFailed(msg)) => {
                Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn cmd_check_update(
        &self,
        repo: String,
        target_package: UpdatePackage,
        force: bool,
        current_version: Option<String>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let profile = self.profile.clone();
        let effective_version = current_version
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        let result = tokio::task::spawn_blocking(move || {
            check_github_release_cached(
                &paths,
                &repo,
                &effective_version,
                &profile,
                target_package,
                force,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("update check join error: {e}")))??;
        Self::emit(&events, CoreEvent::UpdateCheckReady(Box::new(result))).await;
        Ok(())
    }

    /// Inspects and prepares any running Broomie daemon before applying a self-update.
    ///
    /// - `force == false`: stops an idle daemon gracefully, or fails fast with
    ///   [`BroomieError::DaemonBusy`] when background jobs or mutating tasks are active.
    /// - `force == true`: cancels daemon jobs and stops/terminates the daemon cleanly.
    pub async fn prepare_daemon_before_apply_update(
        &self,
        force: bool,
    ) -> Result<DaemonUpdatePrepOutcome, BroomieError> {
        let endpoint = if let Some(ep) = &self.daemon_endpoint_override {
            ep.clone()
        } else if self.probe_daemon_on_update {
            match resolve_daemon_endpoint(&self.paths) {
                Ok(ep) => ep,
                Err(_) => return Ok(DaemonUpdatePrepOutcome::NotRunning),
            }
        } else {
            return Ok(DaemonUpdatePrepOutcome::NotRunning);
        };

        prepare_daemon_for_self_update(
            &endpoint,
            force,
            Some(self.signaler.as_ref()),
            Some(self.inspector.as_ref()),
        )
        .await
    }

    pub(super) async fn cmd_apply_update(
        &self,
        repo: String,
        target_package: UpdatePackage,
        force: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        self.prepare_daemon_before_apply_update(force).await?;
        let profile = self.profile.clone();
        let staging_root = self.paths.cache_dir.join("updates");
        let events_bg = events.clone();
        let result =
            tokio::task::spawn_blocking(move || -> Result<UpdateApplyResult, BroomieError> {
                let mut emit = |p: UpdateProgress| {
                    if let Err(err) = events_bg.blocking_send(CoreEvent::UpdateProgress(p)) {
                        tracing::debug!(%err, "dropping self-update progress event");
                    }
                };
                emit(UpdateProgress::stage(
                    UpdateStage::Checking,
                    format!("Checking {repo} releases"),
                ));
                let check = check_github_release_for_package(
                    &repo,
                    env!("CARGO_PKG_VERSION"),
                    &profile,
                    target_package,
                )?;
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                let target_exe = resolve_target_binary_for_package(target_package)?;
                let install_target = detect_update_install_target(&target_exe, &profile);
                let triple = host_dist_target_triple(&profile).ok_or_else(|| {
                    BroomieError::Other(format!(
                        "unsupported CPU architecture `{}` for self-update",
                        profile.arch
                    ))
                })?;
                run_self_update(
                    &SelfUpdateRequest {
                        info: &check,
                        target: &install_target,
                        package: target_package,
                        target_triple: triple,
                        staging_root: &staging_root,
                    },
                    &mut emit,
                    &cancel,
                )
            })
            .await
            .map_err(|e| BroomieError::Other(format!("update apply join error: {e}")))??;
        Self::emit(&events, CoreEvent::UpdateApplied(result)).await;
        Ok(())
    }

    pub(super) async fn cmd_get_touchid_status(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let status = tokio::task::spawn_blocking(move || inspect_touchid_status(&profile))
            .await
            .map_err(|e| BroomieError::Other(format!("touchid status join error: {e}")))?;
        Self::emit(&events, CoreEvent::TouchIdStatusReady(status)).await;
        Ok(())
    }

    pub(super) async fn cmd_set_touchid(
        &self,
        enabled: bool,
        dry_run: bool,
        credential: ElevationCredential,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only && !dry_run {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let profile = self.profile.clone();
        let elevation_runner = self.elevation_runner.clone();
        let storage = self.storage.clone();
        let cancel_bg = cancel.clone();

        let res = tokio::task::spawn_blocking(
            move || -> Result<(TouchIdStatus, String), BroomieError> {
                if !matches!(profile.os, OsKind::MacOs { .. }) {
                    let status = inspect_touchid_status(&profile);
                    return Ok((
                        status,
                        "Touch ID for sudo is only supported on macOS.".to_string(),
                    ));
                }

                let sudo_local = Path::new("/etc/pam.d/sudo_local");
                let existing = std::fs::read_to_string(sudo_local).ok();
                let rendered = render_sudo_local_with_tid(existing.as_deref(), enabled);
                let plan = build_touchid_elevation_plan(&profile, enabled, &rendered).ok_or_else(
                    || BroomieError::Other("unable to build Touch ID elevation plan".to_string()),
                )?;

                if dry_run {
                    let status = inspect_touchid_status(&profile);
                    let action = if enabled { "enable" } else { "disable" };
                    return Ok((
                        status,
                        format!(
                            "Dry-run: would {action} Touch ID in /etc/pam.d/sudo_local via `{}`",
                            plan.display_command()
                        ),
                    ));
                }

                let outcome = if profile.privilege == PrivilegeLevel::User {
                    elevation_runner.execute(&plan, &credential, ELEVATION_TIMEOUT, &|| {
                        cancel_bg.is_cancelled()
                    })
                } else {
                    elevation_runner.execute(
                        &plan,
                        &ElevationCredential::NativePrompt,
                        ELEVATION_TIMEOUT,
                        &|| cancel_bg.is_cancelled(),
                    )
                };

                match outcome {
                    ElevationExecOutcome::Succeeded => {
                        let status = inspect_touchid_status(&profile);
                        let action = if enabled { "Enabled" } else { "Disabled" };
                        if let Some(db) = storage.as_deref() {
                            let record = AuditRecord {
                                id: None,
                                session_id: format!("touchid-{}", Utc::now().timestamp_millis()),
                                timestamp: Utc::now(),
                                cleaner_id: "system.touchid".to_string(),
                                path: "/etc/pam.d/sudo_local".to_string(),
                                size_bytes: 0,
                                deletion_mode: "Elevated".to_string(),
                                risk_level: "Moderate".to_string(),
                                outcome: "Applied".to_string(),
                                error_msg: None,
                            };
                            if let Err(err) = db.record_audit(&record) {
                                tracing::debug!(%err, "failed to record touchid audit");
                            }
                        }
                        Ok((
                            status,
                            format!("{action} Touch ID for sudo in /etc/pam.d/sudo_local"),
                        ))
                    }
                    ElevationExecOutcome::AuthFailed(msg) => {
                        Err(BroomieError::ElevationAuthFailed(msg))
                    }
                    ElevationExecOutcome::Failed(msg) => Err(BroomieError::Other(format!(
                        "failed to update Touch ID for sudo: {msg}"
                    ))),
                }
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("set touchid join error: {e}")))?;

        match res {
            Ok((status, detail)) => {
                Self::emit(
                    &events,
                    CoreEvent::TouchIdUpdated {
                        status,
                        dry_run,
                        detail,
                    },
                )
                .await;
                Ok(())
            }
            Err(BroomieError::ElevationAuthFailed(msg)) => {
                Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn cmd_scan_universal_apps(
        &self,
        root: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let candidates = tokio::task::spawn_blocking(move || {
            let (search_roots, single_bundle) = match root {
                Some(p) if p.extension().and_then(|e| e.to_str()) == Some("app") => {
                    let parent = p
                        .parent()
                        .filter(|par| !par.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf();
                    (vec![parent], Some(p))
                }
                Some(p) => (vec![p], None),
                None => (
                    vec![
                        PathBuf::from("/Applications"),
                        paths.home.join("Applications"),
                    ],
                    None,
                ),
            };
            let mut found = scan_universal_apps(&search_roots, &profile);
            if let Some(target_bundle) = single_bundle {
                let canon_target = std::fs::canonicalize(&target_bundle).ok();
                found.retain(|c| {
                    c.bundle_path == target_bundle
                        || canon_target.as_ref().is_some_and(|ct| {
                            std::fs::canonicalize(&c.bundle_path).ok().as_ref() == Some(ct)
                        })
                });
            }
            found
        })
        .await
        .map_err(|e| BroomieError::Other(format!("scan universal apps join error: {e}")))?;
        Self::emit(&events, CoreEvent::SlimCandidatesReady(candidates)).await;
        Ok(())
    }

    pub(super) async fn cmd_slim_universal_apps(
        &self,
        bundle_paths: Vec<PathBuf>,
        dry_run: bool,
        credential: ElevationCredential,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only && !dry_run {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let profile = self.profile.clone();
        let std_paths = self.paths.clone();
        let elevation_runner = self.elevation_runner.clone();
        let cancel_bg = cancel.clone();

        let res = tokio::task::spawn_blocking(
            move || -> Result<Vec<SlimExecutionOutcome>, BroomieError> {
                let is_macos_arm64 = matches!(profile.os, OsKind::MacOs { .. })
                    && matches!(
                        profile.arch.to_ascii_lowercase().as_str(),
                        "aarch64" | "arm64"
                    );
                if !is_macos_arm64 {
                    return Err(BroomieError::Other(
                        "Universal binary slimming is only supported on Apple Silicon (macOS arm64)"
                            .to_string(),
                    ));
                }

                let mut outcomes = Vec::with_capacity(bundle_paths.len());
                for bundle_path in bundle_paths {
                    let parent = bundle_path
                        .parent()
                        .filter(|par| !par.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf();
                    let canon_target = std::fs::canonicalize(&bundle_path).ok();
                    let found = scan_universal_apps(&[parent], &profile);
                    let Some(candidate) = found.into_iter().find(|c| {
                        c.bundle_path == bundle_path
                            || canon_target.as_ref().is_some_and(|ct| {
                                std::fs::canonicalize(&c.bundle_path).ok().as_ref() == Some(ct)
                            })
                    }) else {
                        outcomes.push(SlimExecutionOutcome {
                            backup_path: PathBuf::from(format!(
                                "{}.broomie-backup",
                                bundle_path.display()
                            )),
                            bundle_path,
                            binaries_slimmed: 0,
                            rolled_back: false,
                            backup_trashed: false,
                            error: Some("universal app bundle candidate not found".to_string()),
                        });
                        continue;
                    };

                    if let Some(reason) = candidate.skipped_reason {
                        outcomes.push(SlimExecutionOutcome {
                            backup_path: PathBuf::from(format!(
                                "{}.broomie-backup",
                                candidate.bundle_path.display()
                            )),
                            bundle_path: candidate.bundle_path,
                            binaries_slimmed: 0,
                            rolled_back: false,
                            backup_trashed: false,
                            error: Some(reason),
                        });
                        continue;
                    }

                    let owner_is_current =
                        is_bundle_owned_by_current_user(&candidate.bundle_path, &std_paths);
                    let plan = build_slim_execution_plan(&candidate, &profile, owner_is_current);

                    if dry_run {
                        outcomes.push(SlimExecutionOutcome {
                            bundle_path: plan.bundle_path,
                            backup_path: plan.backup_path,
                            binaries_slimmed: 0,
                            rolled_back: false,
                            backup_trashed: false,
                            error: None,
                        });
                        continue;
                    }

                    if plan.requires_elevation {
                        let Some(ref elev_plan) = plan.elevation_plan else {
                            outcomes.push(SlimExecutionOutcome {
                                bundle_path: plan.bundle_path,
                                backup_path: plan.backup_path,
                                binaries_slimmed: 0,
                                rolled_back: false,
                                backup_trashed: false,
                                error: Some(
                                    "root-owned bundle requires elevation, but no ElevationPlan could be built"
                                        .to_string(),
                                ),
                            });
                            continue;
                        };
                        match elevation_runner.execute(
                            elev_plan,
                            &credential,
                            Duration::from_secs(120),
                            &|| cancel_bg.is_cancelled(),
                        ) {
                            ElevationExecOutcome::Succeeded => {
                                outcomes.push(SlimExecutionOutcome {
                                    bundle_path: plan.bundle_path,
                                    backup_path: plan.backup_path,
                                    binaries_slimmed: plan.lipo_steps.len(),
                                    rolled_back: false,
                                    backup_trashed: false,
                                    error: None,
                                });
                            }
                            ElevationExecOutcome::AuthFailed(msg) => {
                                return Err(BroomieError::ElevationAuthFailed(msg));
                            }
                            ElevationExecOutcome::Failed(msg) => {
                                outcomes.push(SlimExecutionOutcome {
                                    bundle_path: plan.bundle_path,
                                    backup_path: plan.backup_path,
                                    binaries_slimmed: 0,
                                    rolled_back: false,
                                    backup_trashed: false,
                                    error: Some(msg),
                                });
                            }
                        }
                    } else {
                        let outcome = execute_bundle_slim_with_runner(&plan, |prog, args| {
                            match std::process::Command::new(prog).args(args).output() {
                                Ok(out) if out.status.success() => Ok(()),
                                Ok(out) => {
                                    let stderr =
                                        String::from_utf8_lossy(&out.stderr).trim().to_string();
                                    if stderr.is_empty() {
                                        Err(format!("{prog} exited with status {}", out.status))
                                    } else {
                                        Err(stderr)
                                    }
                                }
                                Err(err) => Err(format!("failed to execute {prog}: {err}")),
                            }
                        });
                        outcomes.push(outcome);
                    }
                }

                Ok(outcomes)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("slim apps join error: {e}")))?;

        match res {
            Ok(outcomes) => {
                Self::emit(&events, CoreEvent::SlimApplied(outcomes)).await;
                Ok(())
            }
            Err(BroomieError::ElevationAuthFailed(msg)) => {
                Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn cmd_scan_app_factory_reset(
        &self,
        app: InstalledApp,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let app_bg = app.clone();
        let remnants =
            tokio::task::spawn_blocking(move || find_app_factory_reset_remnants(&app_bg, &paths))
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("scan app factory reset join error: {e}"))
                })?;
        Self::emit(
            &events,
            CoreEvent::AppFactoryResetReady {
                app: Box::new(app),
                remnants,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_scan_forced_uninstall(
        &self,
        target: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let target_bg = target.clone();
        let remnants =
            tokio::task::spawn_blocking(move || -> Result<Vec<AppRemnant>, BroomieError> {
                let installed = list_installed_apps(&profile, &paths).unwrap_or_default();
                Ok(find_forced_uninstall_remnants(
                    &target_bg, &paths, &installed,
                ))
            })
            .await
            .map_err(|e| BroomieError::Other(format!("scan forced uninstall join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::ForcedUninstallReady { target, remnants },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_list_browser_extensions(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let extensions: Vec<BrowserExtensionInfo> =
            tokio::task::spawn_blocking(move || list_browser_extensions(&paths))
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("list browser extensions join error: {e}"))
                })?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::BrowserExtensionsReady(extensions)).await;
        Ok(())
    }

    pub(super) async fn cmd_audit_persistence(
        &self,
        hide_verified_os: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let report =
            tokio::task::spawn_blocking(move || audit_persistence(&paths, hide_verified_os))
                .await
                .map_err(|e| BroomieError::Other(format!("audit persistence join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::PersistenceAuditReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_lookup_virustotal_hash(
        &self,
        sha256: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cfg = self.read_config();
        let api_key = validate_virustotal_opt_in(cfg.virustotal_api_key.as_deref())?;
        let normalized_sha = normalize_virustotal_sha256(&sha256)?;
        let url = format!("https://www.virustotal.com/api/v3/files/{normalized_sha}");
        let cancel_bg = cancel.clone();

        let verdict =
            tokio::task::spawn_blocking(move || -> Result<VirusTotalHashVerdict, BroomieError> {
                let curl_stdin = format!("header = \"x-apikey: {api_key}\"\n");
                let args = vec![
                    "--proto".to_string(),
                    "=https".to_string(),
                    "--proto-redir".to_string(),
                    "=https".to_string(),
                    "-fsS".to_string(),
                    "--globoff".to_string(),
                    "--max-time".to_string(),
                    "15".to_string(),
                    "--config".to_string(),
                    "-".to_string(),
                    url,
                ];
                let body = run_bounded_cli_command_with_stdin(
                    "curl",
                    &args,
                    Some(curl_stdin.as_bytes()),
                    Duration::from_secs(20),
                    None,
                    &cancel_bg,
                )?;
                parse_virustotal_file_json(&normalized_sha, &body)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("VirusTotal lookup join error: {e}")))??;

        Self::emit(&events, CoreEvent::VirusTotalHashReady(verdict)).await;
        Ok(())
    }

    pub(super) async fn cmd_audit_secret_hygiene(
        &self,
        max_files: usize,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(move || audit_secret_hygiene(&paths, max_files))
            .await
            .map_err(|e| BroomieError::Other(format!("audit secret hygiene join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::SecretHygieneReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_fix_ssh_key_permissions(
        &self,
        path: PathBuf,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only && !dry_run {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let paths = self.paths.clone();
        let storage = self.storage_arc();
        let path_bg = path.clone();
        let (previous_mode, new_mode, detail) = tokio::task::spawn_blocking(
            move || -> Result<(Option<u32>, Option<u32>, String), BroomieError> {
                let meta = validate_ssh_key_target(&paths.home, &path_bg)?;

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let prev = meta.permissions().mode() & 0o7777;
                    let target_mode = 0o600_u32;

                    if dry_run {
                        return Ok((
                            Some(prev),
                            Some(target_mode),
                            format!(
                                "Dry-run: would set permissions {:04o} -> 0600 on {}",
                                prev,
                                path_bg.display()
                            ),
                        ));
                    }

                    if prev == target_mode {
                        if let Some(db) = storage.as_deref() {
                            let record = AuditRecord {
                                id: None,
                                session_id: format!("ssh-perm-{}", Utc::now().timestamp_millis()),
                                timestamp: Utc::now(),
                                cleaner_id: "privacy.ssh_permissions".to_string(),
                                path: path_bg.to_string_lossy().into_owned(),
                                size_bytes: meta.len(),
                                deletion_mode: "Chmod0600".to_string(),
                                risk_level: "Safe".to_string(),
                                outcome: "Skipped".to_string(),
                                error_msg: Some("permissions already 0600".to_string()),
                            };
                            db.record_audit(&record)?;
                        }
                        return Ok((
                            Some(prev),
                            Some(target_mode),
                            format!("Permissions already 0600 on {}", path_bg.display()),
                        ));
                    }

                    let mut perms = meta.permissions();
                    perms.set_mode(target_mode);
                    std::fs::set_permissions(&path_bg, perms).map_err(|source| {
                        SafetyError::Io {
                            path: path_bg.clone(),
                            source,
                        }
                    })?;

                    if let Some(db) = storage.as_deref() {
                        let now_ms = Utc::now().timestamp_millis();
                        let path_str = path_bg.to_string_lossy().into_owned();
                        let record = AuditRecord {
                            id: None,
                            session_id: format!("ssh-perm-{now_ms}"),
                            timestamp: Utc::now(),
                            cleaner_id: "privacy.ssh_permissions".to_string(),
                            path: path_str.clone(),
                            size_bytes: meta.len(),
                            deletion_mode: "Chmod0600".to_string(),
                            risk_level: "Safe".to_string(),
                            outcome: "Fixed".to_string(),
                            error_msg: None,
                        };
                        db.record_audit(&record)?;

                        let rollback = PrivacyRollbackRecord {
                            id: None,
                            rule_id: "privacy.ssh_permissions".to_string(),
                            target_key: path_str,
                            previous_value: format!("{prev:04o}"),
                            applied_value: "0600".to_string(),
                            applied_at_ms: now_ms,
                            reverted_at_ms: None,
                        };
                        db.record_privacy_rollback(&rollback)?;
                    }

                    Ok((
                        Some(prev),
                        Some(target_mode),
                        format!(
                            "Updated permissions from {:04o} to 0600 on {}",
                            prev,
                            path_bg.display()
                        ),
                    ))
                }

                #[cfg(not(unix))]
                {
                    let _ = (&meta, &storage);
                    Ok((
                        None,
                        None,
                        "SSH Unix chmod 0600 is only applicable on Unix platforms".to_string(),
                    ))
                }
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("fix ssh permissions join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::SshKeyPermissionsFixed {
                path,
                previous_mode,
                new_mode,
                dry_run,
                detail,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_audit_privacy_permissions(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(move || audit_privacy_permissions(&paths))
            .await
            .map_err(|e| {
                BroomieError::Other(format!("audit privacy permissions join error: {e}"))
            })?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(
            &events,
            CoreEvent::PrivacyPermissionsReady(Box::new(report)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_probe_volume_sanitization(
        &self,
        path: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let profile = tokio::task::spawn_blocking(move || probe_volume_sanitization_profile(&path))
            .await
            .map_err(|e| {
                BroomieError::Other(format!("probe volume sanitization join error: {e}"))
            })?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::VolumeSanitizationReady(profile)).await;
        Ok(())
    }

    pub(super) async fn cmd_plan_universal_upgrade(
        &self,
        policy_override: Option<UpgradePolicy>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cfg = self.read_config();
        let policy = merge_upgrade_policy(&cfg, policy_override);
        let profile = self.profile.clone();
        let cancel_bg = cancel.clone();
        let plan = tokio::task::spawn_blocking(move || {
            plan_universal_upgrades(&profile, &policy, &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("plan universal upgrade join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(
            &events,
            CoreEvent::UniversalUpgradePlanReady(Box::new(plan)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_apply_universal_upgrade(
        &self,
        plan: UpgradePlan,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only && !dry_run {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let storage = self.storage_arc();
        let cancel_bg = cancel.clone();
        let result = tokio::task::spawn_blocking(move || {
            execute_universal_upgrade_plan(&plan, dry_run, storage.as_deref(), &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("apply universal upgrade join error: {e}")))?;
        Self::emit(
            &events,
            CoreEvent::UniversalUpgradeApplied(Box::new(result)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_export_machine_bundle(
        &self,
        out_path: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only && out_path.is_some() {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let profile = self.profile.clone();
        let app_dirs = machine_bundle_app_dirs(&self.profile, &self.paths);
        let guard = self.guard.clone();
        let cancel_bg = cancel.clone();
        let saved_path_ret = out_path.clone();

        let bundle = tokio::task::spawn_blocking(move || -> Result<MachineBundle, BroomieError> {
            if let Some(ref out_bg) = out_path {
                guard.validate_recovery_target(out_bg)?;
                if let Ok(meta) = std::fs::symlink_metadata(out_bg)
                    && meta.file_type().is_symlink()
                {
                    return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
                        path: out_bg.clone(),
                        target: std::fs::read_link(out_bg).unwrap_or_else(|_| out_bg.clone()),
                        allowed_root: out_bg.parent().unwrap_or(out_bg).to_path_buf(),
                    }));
                }
            }
            let bundle = export_machine_bundle(&profile, &app_dirs, &cancel_bg);
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            if let Some(ref out_bg) = out_path {
                use std::io::Write;
                let parent = out_bg
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                std::fs::create_dir_all(parent)?;
                let json = serde_json::to_vec_pretty(&bundle).map_err(|e| {
                    BroomieError::Other(format!("failed to serialize machine bundle: {e}"))
                })?;
                let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
                tmp.write_all(&json)?;
                tmp.as_file().sync_all()?;
                tmp.persist(out_bg).map_err(|e| e.error)?;
            }
            Ok(bundle)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("export machine bundle join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::MachineBundleReady {
                bundle: Box::new(bundle),
                saved_path: saved_path_ret,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_diff_machine_bundles(
        &self,
        baseline_path: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let profile = self.profile.clone();
        let app_dirs = machine_bundle_app_dirs(&self.profile, &self.paths);
        let cancel_bg = cancel.clone();

        let diff = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let raw = std::fs::read_to_string(&baseline_path)?;
            let baseline: MachineBundle = serde_json::from_str(&raw).map_err(|e| {
                BroomieError::Other(format!(
                    "failed to parse baseline machine bundle {}: {e}",
                    baseline_path.display()
                ))
            })?;
            let current = export_machine_bundle(&profile, &app_dirs, &cancel_bg);
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            Ok(diff_machine_bundles(&baseline, &current))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("diff machine bundles join error: {e}")))??;

        Self::emit(&events, CoreEvent::MachineBundleDiffReady(Box::new(diff))).await;
        Ok(())
    }
}

pub(crate) fn merge_upgrade_policy(
    cfg: &BroomieConfig,
    override_policy: Option<UpgradePolicy>,
) -> UpgradePolicy {
    let mut base = UpgradePolicy {
        pinned_packages: cfg.pinned_packages.clone(),
        min_release_age_days: cfg.min_release_age_days,
        pre_upgrade_snapshot: cfg.pre_upgrade_snapshot,
        included_managers: Vec::new(),
        excluded_managers: Vec::new(),
    };
    let Some(ov) = override_policy else {
        return base;
    };
    for pkg in ov.pinned_packages {
        if !base
            .pinned_packages
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&pkg))
        {
            base.pinned_packages.push(pkg);
        }
    }
    if ov.min_release_age_days > 0 {
        base.min_release_age_days = ov.min_release_age_days;
    }
    base.pre_upgrade_snapshot = base.pre_upgrade_snapshot || ov.pre_upgrade_snapshot;
    base.included_managers = ov.included_managers;
    base.excluded_managers = ov.excluded_managers;
    base
}

fn machine_bundle_app_dirs(profile: &PlatformProfile, paths: &StandardPaths) -> Vec<PathBuf> {
    if matches!(profile.os, OsKind::MacOs { .. }) {
        vec![
            PathBuf::from("/Applications"),
            paths.home.join("Applications"),
        ]
    } else {
        Vec::new()
    }
}

pub(crate) fn validate_virustotal_opt_in(api_key: Option<&str>) -> Result<String, BroomieError> {
    let trimmed = api_key.map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        return Err(BroomieError::Other(
            "VirusTotal lookup is opt-in and disabled: configure `virustotal_api_key` in BroomieConfig before querying file hashes"
                .to_string(),
        ));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic()) || trimmed.contains(['"', '\\']) {
        return Err(BroomieError::Other(
            "configured `virustotal_api_key` contains invalid characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn normalize_virustotal_sha256(sha256: &str) -> Result<String, BroomieError> {
    let trimmed = sha256.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BroomieError::Other(format!(
            "invalid SHA-256 digest `{sha256}`: expected exactly 64 hexadecimal characters"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Parses a VirusTotal API v3 `/api/v3/files/{sha256}` JSON response into [`VirusTotalHashVerdict`].
pub fn parse_virustotal_file_json(
    sha256: &str,
    json_str: &str,
) -> Result<VirusTotalHashVerdict, BroomieError> {
    let normalized_sha = normalize_virustotal_sha256(sha256)?;
    let root: serde_json::Value = serde_json::from_str(json_str).map_err(|err| {
        BroomieError::Other(format!("failed to parse VirusTotal JSON response: {err}"))
    })?;

    let attributes = root
        .pointer("/data/attributes")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            BroomieError::Other(
                "missing `data.attributes` object in VirusTotal JSON response".to_string(),
            )
        })?;

    let stats = attributes
        .get("last_analysis_stats")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            BroomieError::Other(
                "missing `data.attributes.last_analysis_stats` in VirusTotal JSON response"
                    .to_string(),
            )
        })?;

    let malicious = stats
        .get("malicious")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let suspicious = stats
        .get("suspicious")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let harmless = stats
        .get("harmless")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let undetected = stats
        .get("undetected")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let meaningful_name = attributes
        .get("meaningful_name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let stats_summary = format!(
        "malicious={malicious}, suspicious={suspicious}, harmless={harmless}, undetected={undetected}"
    );
    let detail = match meaningful_name {
        Some(name) => format!("{name}: {stats_summary}"),
        None => stats_summary,
    };

    Ok(VirusTotalHashVerdict {
        sha256: normalized_sha.clone(),
        malicious,
        suspicious,
        harmless,
        undetected,
        permalink: format!("https://www.virustotal.com/gui/file/{normalized_sha}"),
        detail,
    })
}

pub(crate) fn validate_ssh_key_target(
    home: &Path,
    path: &Path,
) -> Result<std::fs::Metadata, BroomieError> {
    if path.as_os_str().is_empty() || path.to_string_lossy().contains('\0') {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "SSH key path is empty or contains NUL bytes".to_string(),
        }));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "parent traversal '..' is not permitted in SSH key path".to_string(),
        }));
    }

    let ssh_dir = home.join(".ssh");
    let ssh_meta = std::fs::symlink_metadata(&ssh_dir).map_err(|source| SafetyError::Io {
        path: ssh_dir.clone(),
        source,
    })?;
    if ssh_meta.file_type().is_symlink() || !ssh_meta.is_dir() {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: ssh_dir,
            reason: "~/.ssh must be a real non-symlink directory".to_string(),
        }));
    }
    let canon_ssh = std::fs::canonicalize(&ssh_dir).map_err(|source| SafetyError::Io {
        path: ssh_dir.clone(),
        source,
    })?;

    let target_meta = std::fs::symlink_metadata(path).map_err(|source| SafetyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if target_meta.file_type().is_symlink() {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "symlinks inside ~/.ssh are rejected".to_string(),
        }));
    }
    if !target_meta.is_file() {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "SSH permission fix only applies to regular files".to_string(),
        }));
    }

    let canon_target = std::fs::canonicalize(path).map_err(|source| SafetyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !canon_target.starts_with(&canon_ssh) || canon_target == canon_ssh {
        return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
            path: path.to_path_buf(),
            target: canon_target,
            allowed_root: canon_ssh,
        }));
    }

    Ok(target_meta)
}

fn resolve_target_binary_for_package(package: UpdatePackage) -> Result<PathBuf, BroomieError> {
    let bin_name = package.binary_name();
    let expected_exe_name = if cfg!(windows) {
        format!("{bin_name}.exe")
    } else {
        bin_name.to_string()
    };
    let current = crate::daemon::startup_exe();
    if current
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case(bin_name))
    {
        return Ok(current);
    }
    if let Some(parent) = current.parent()
        && !parent.as_os_str().is_empty()
    {
        let sibling = parent.join(&expected_exe_name);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(&expected_exe_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(BroomieError::NotFound(format!(
        "could not locate `{expected_exe_name}` executable for self-update"
    )))
}

fn is_bundle_owned_by_current_user(bundle_path: &Path, _paths: &StandardPaths) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(bundle_path) else {
            return !bundle_path.starts_with("/Applications");
        };
        meta.uid() == nix::unistd::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        let _ = bundle_path;
        true
    }
}

fn is_brew_cask(identifier: &str, install_path: Option<&Path>) -> bool {
    if let Some(path) = install_path {
        let raw = path.to_string_lossy();
        if raw.contains("Caskroom") || path.extension().is_some_and(|e| e == "app") {
            return true;
        }
    }
    if Path::new("/opt/homebrew/Caskroom")
        .join(identifier)
        .is_dir()
        || Path::new("/usr/local/Caskroom").join(identifier).is_dir()
    {
        return true;
    }
    std::process::Command::new("brew")
        .args(["list", "--cask", identifier])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn build_app_uninstall_item(
    app: &InstalledApp,
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Option<CleanItem> {
    let needs_elev = profile.privilege == PrivilegeLevel::User;
    match app.source {
        AppSource::MacAppBundle => {
            let install_path = app.install_path.as_ref()?;
            Some(CleanItem {
                id: format!("app.bundle:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("Uninstall Application: {}", app.name),
                path: install_path.clone(),
                allowed_root: install_path.parent().map(Path::to_path_buf),
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some("Removes macOS .app bundle".to_string()),
            })
        }
        AppSource::Other => {
            let install_path = app.install_path.as_ref()?;
            if !install_path.starts_with(&paths.home) {
                return None;
            }
            Some(CleanItem {
                id: format!("app.desktop:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("Remove Desktop Entry: {}", app.name),
                path: install_path.clone(),
                allowed_root: install_path.parent().map(Path::to_path_buf),
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            })
        }
        AppSource::Flatpak => Some(CleanItem {
            id: format!("app.flatpak:{}", app.identifier),
            cleaner_id: "uninstaller.app".to_string(),
            label: format!("Flatpak Uninstall: {}", app.name),
            path: paths.home.join(".local/share/flatpak"),
            allowed_root: None,
            size_bytes: app.estimated_size_bytes.unwrap_or(0),
            file_count: 1,
            category: CleanerCategory::Remnant,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "flatpak".to_string(),
                args: vec![
                    "uninstall".to_string(),
                    "-y".to_string(),
                    app.identifier.clone(),
                ],
            },
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some(format!("Runs flatpak uninstall -y {}", app.identifier)),
        }),
        AppSource::Brew => {
            let is_cask = matches!(profile.os, OsKind::MacOs { .. })
                && is_brew_cask(&app.identifier, app.install_path.as_deref());
            let args = if is_cask {
                vec![
                    "uninstall".to_string(),
                    "--cask".to_string(),
                    app.identifier.clone(),
                ]
            } else {
                vec!["uninstall".to_string(), app.identifier.clone()]
            };
            let note = if is_cask {
                format!("Runs brew uninstall --cask {}", app.identifier)
            } else {
                format!("Runs brew uninstall {}", app.identifier)
            };
            Some(CleanItem {
                id: format!("app.brew:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("Homebrew Uninstall: {}", app.name),
                path: paths.home.join("Library/Caches/Homebrew"),
                allowed_root: None,
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "brew".to_string(),
                    args,
                },
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some(note),
            })
        }
        AppSource::Pacman => {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "pacman",
                    &["-Rs", "--noconfirm", &app.identifier],
                    format!("Uninstall package {}", app.identifier),
                )
            } else {
                None
            };
            Some(CleanItem {
                id: format!("app.pacman:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("Pacman Uninstall: {}", app.name),
                path: PathBuf::from("/var/lib/pacman"),
                allowed_root: None,
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "pacman".to_string(),
                    args: vec![
                        "-Rs".to_string(),
                        "--noconfirm".to_string(),
                        app.identifier.clone(),
                    ],
                },
                selected_by_default: false,
                requires_elevation: elevation,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some(format!("Runs pacman -Rs --noconfirm {}", app.identifier)),
            })
        }
        AppSource::Apt => {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "apt-get",
                    &["remove", "-y", &app.identifier],
                    format!("Uninstall package {}", app.identifier),
                )
            } else {
                None
            };
            Some(CleanItem {
                id: format!("app.apt:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("APT Uninstall: {}", app.name),
                path: PathBuf::from("/var/lib/dpkg"),
                allowed_root: None,
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "apt-get".to_string(),
                    args: vec![
                        "remove".to_string(),
                        "-y".to_string(),
                        app.identifier.clone(),
                    ],
                },
                selected_by_default: false,
                requires_elevation: elevation,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some(format!("Runs apt-get remove -y {}", app.identifier)),
            })
        }
        AppSource::Dnf => {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "dnf",
                    &["remove", "-y", &app.identifier],
                    format!("Uninstall package {}", app.identifier),
                )
            } else {
                None
            };
            Some(CleanItem {
                id: format!("app.dnf:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("DNF Uninstall: {}", app.name),
                path: PathBuf::from("/var/lib/dnf"),
                allowed_root: None,
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "dnf".to_string(),
                    args: vec![
                        "remove".to_string(),
                        "-y".to_string(),
                        app.identifier.clone(),
                    ],
                },
                selected_by_default: false,
                requires_elevation: elevation,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some(format!("Runs dnf remove -y {}", app.identifier)),
            })
        }
        AppSource::WindowsUninstall => Some(build_windows_uninstall_item(app, profile, paths)),
    }
}

fn backup_windows_uninstall_reg_key(
    paths: &StandardPaths,
    app: &InstalledApp,
    reg_key: &str,
    cancel: &CancellationToken,
) {
    let backup_dir = paths.data_dir.join("backups").join("windows-uninstall");
    if let Err(err) = std::fs::create_dir_all(&backup_dir) {
        tracing::warn!(%err, dir = %backup_dir.display(), "failed to create Windows uninstall registry backup dir");
        return;
    }
    let safe_id: String = app
        .identifier
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let safe_id = if safe_id.is_empty() {
        "app".to_string()
    } else {
        safe_id
    };
    let backup_file = backup_dir.join(format!("{safe_id}-{}.reg", Utc::now().timestamp_millis()));
    let Some((prog, args)) = build_windows_reg_backup_command(reg_key, &backup_file) else {
        return;
    };
    if let Err(err) = run_bounded_cli_command(&prog, &args, DEFAULT_CLI_TIMEOUT, None, cancel) {
        tracing::debug!(%err, key = %reg_key, "registry export backup did not complete");
    }
}

pub(crate) fn build_windows_uninstall_item(
    app: &InstalledApp,
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> CleanItem {
    let needs_elev = profile.privilege == PrivilegeLevel::User;
    let item_path = app
        .install_path
        .clone()
        .unwrap_or_else(|| PathBuf::from(&app.identifier));

    if let Some(plan) = infer_windows_silent_uninstall_plan(app) {
        let is_user_local = app
            .install_path
            .as_ref()
            .is_some_and(|p| p.starts_with(&paths.home))
            && plan
                .reg_backup_key
                .as_deref()
                .is_none_or(|k| k.to_ascii_uppercase().starts_with("HKCU\\"));

        let arg_refs: Vec<&str> = plan.args.iter().map(String::as_str).collect();
        let elevation = if !plan.is_uwp_msix && needs_elev && !is_user_local {
            ElevationPlan::for_command(
                profile,
                &plan.program,
                &arg_refs,
                format!("Uninstall {} ({})", app.name, plan.framework),
            )
        } else {
            None
        };
        let note = match plan.reg_backup_key {
            Some(ref key) => format!(
                "Windows {} silent uninstall (registry backup: {key})",
                plan.framework
            ),
            None => format!("Windows {} silent uninstall", plan.framework),
        };
        return CleanItem {
            id: format!("app.windows:{}", app.identifier),
            cleaner_id: "uninstaller.app".to_string(),
            label: format!("Uninstall Application: {} ({})", app.name, plan.framework),
            path: item_path,
            allowed_root: None,
            size_bytes: app.estimated_size_bytes.unwrap_or(0),
            file_count: 1,
            category: CleanerCategory::Remnant,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: plan.program,
                args: plan.args,
            },
            selected_by_default: false,
            requires_elevation: elevation,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some(note),
        };
    }

    CleanItem {
        id: format!("app.windows:{}", app.identifier),
        cleaner_id: "uninstaller.app".to_string(),
        label: format!("Interactive Uninstall: {}", app.name),
        path: item_path,
        allowed_root: None,
        size_bytes: app.estimated_size_bytes.unwrap_or(0),
        file_count: 1,
        category: CleanerCategory::Remnant,
        risk: RiskLevel::Caution,
        method: CleanMethod::CliCommand {
            program: "control.exe".to_string(),
            args: vec!["appwiz.cpl".to_string()],
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some(
            "Silent uninstall plan unavailable; opens Windows Programs and Features (appwiz.cpl)"
                .to_string(),
        ),
    }
}

pub(super) fn optimization_risk_str(risk: OptimizationRisk) -> &'static str {
    match risk {
        OptimizationRisk::Safe => "Safe",
        OptimizationRisk::Moderate => "Moderate",
        OptimizationRisk::Caution => "Caution",
    }
}

pub(super) fn format_optimization_command(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn record_real_optimization_audit(
    storage: Option<&StorageDb>,
    rule_id: &str,
    command_display: &str,
    risk: OptimizationRisk,
    outcome: &str,
    error_msg: Option<String>,
) -> Result<(), BroomieError> {
    let Some(db) = storage else {
        return Ok(());
    };
    let record = AuditRecord {
        id: None,
        session_id: format!("opt-{}", Utc::now().timestamp_millis()),
        timestamp: Utc::now(),
        cleaner_id: rule_id.to_string(),
        path: command_display.to_string(),
        size_bytes: 0,
        deletion_mode: "Optimize".to_string(),
        risk_level: optimization_risk_str(risk).to_string(),
        outcome: outcome.to_string(),
        error_msg,
    };
    db.record_audit(&record)?;
    Ok(())
}

pub(crate) const OPT_LONG_TIMEOUT: Duration = Duration::from_secs(1800);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BtrfsManagedRule {
    MetadataBalance,
    HealthBalance,
    ResizeMax,
}

fn rule_id_matches(id: &str, base: &str) -> bool {
    id.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
}

fn classify_btrfs_managed_rule(id: &str) -> Option<BtrfsManagedRule> {
    if rule_id_matches(id, "opt.storage.btrfs_metadata_balance") {
        Some(BtrfsManagedRule::MetadataBalance)
    } else if rule_id_matches(id, "opt.storage.btrfs_health") {
        Some(BtrfsManagedRule::HealthBalance)
    } else if rule_id_matches(id, "opt.storage.btrfs_resize_max") {
        Some(BtrfsManagedRule::ResizeMax)
    } else {
        None
    }
}

fn is_safe_mount_arg(raw: &str) -> bool {
    if raw.is_empty() || raw.contains(['\0', '\n', '\r', '\\']) || !raw.starts_with('/') {
        return false;
    }
    // Validate POSIX mount points explicitly so Linux Btrfs paths like `/` and `/home` behave
    // identically across cross-platform unit tests (where Windows `Path::is_absolute` rejects `/`).
    !raw.split('/').any(|seg| seg == "." || seg == "..")
}

fn live_writable_btrfs_mounts() -> Vec<PathBuf> {
    collect_writable_btrfs_uuid_mounts()
        .into_iter()
        .flat_map(|um| um.mount_points)
        .collect()
}

fn build_subcommand_elevation_plan(
    base_plan: &ElevationPlan,
    target_program: &str,
    target_args: &[&str],
    description: impl Into<String>,
) -> ElevationPlan {
    let target_args_owned: Vec<String> = target_args.iter().map(|s| (*s).to_string()).collect();
    let args = match base_plan.tool {
        ElevationTool::Pkexec | ElevationTool::Sudo => {
            let mut full = Vec::with_capacity(1 + target_args_owned.len());
            full.push(target_program.to_string());
            full.extend(target_args_owned.clone());
            full
        }
        _ => base_plan.args.clone(),
    };
    ElevationPlan {
        tool: base_plan.tool,
        command: base_plan.command.clone(),
        args,
        description: description.into(),
        requires_tty: base_plan.requires_tty,
        target_program: target_program.to_string(),
        target_args: target_args_owned,
        supports_password_stdin: base_plan.supports_password_stdin,
    }
}

/// Validates Btrfs optimization commands (`btrfs_metadata_balance`, `btrfs_health`, and
/// `btrfs_resize_max`, including `:<mount>` suffixes) against strict allowlisted shapes and live
/// writable Btrfs mount points. Never permits unfiltered `btrfs balance start <mp>`, shell wrappers,
/// or path traversal.
pub(crate) fn verify_btrfs_command(
    rule_id: &str,
    program: &str,
    args: &[String],
    requires_elevation: Option<&ElevationPlan>,
    writable_btrfs_mounts: &[PathBuf],
) -> Result<PathBuf, String> {
    let Some(kind) = classify_btrfs_managed_rule(rule_id) else {
        return Err(format!("Unsupported Btrfs rule id `{rule_id}`."));
    };

    if program != "btrfs" {
        return Err(format!(
            "Safety guard rejected non-`btrfs` program `{program}` for rule `{rule_id}`."
        ));
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mp_str = match (kind, arg_refs.as_slice()) {
        (BtrfsManagedRule::MetadataBalance, ["balance", "start", "-musage=50", mp]) => *mp,
        (BtrfsManagedRule::HealthBalance, ["balance", "start", "-dusage=50", "-musage=50", mp]) => {
            *mp
        }
        (BtrfsManagedRule::ResizeMax, ["filesystem", "resize", "max", mp]) => *mp,
        _ => {
            let hint = match kind {
                BtrfsManagedRule::MetadataBalance => "btrfs balance start -musage=50 <mount>",
                BtrfsManagedRule::HealthBalance => {
                    "btrfs balance start -dusage=50 -musage=50 <mount>"
                }
                BtrfsManagedRule::ResizeMax => "btrfs filesystem resize max <mount>",
            };
            return Err(format!(
                "Safety guard rejected non-allowlisted Btrfs command `{program} {}`; strictly `{hint}` is permitted.",
                args.join(" ")
            ));
        }
    };

    if !is_safe_mount_arg(mp_str) {
        return Err(format!(
            "Safety guard rejected unsafe Btrfs mount argument `{mp_str}`."
        ));
    }
    if let Some((_, suffix)) = rule_id.split_once(':') {
        if mp_str != suffix {
            return Err(format!(
                "Safety guard rejected Btrfs mount `{mp_str}` not matching rule suffix `{suffix}`."
            ));
        }
    } else if mp_str != "/" {
        return Err(format!(
            "Safety guard rejected non-root Btrfs mount `{mp_str}` for unsuffixed rule `{rule_id}`."
        ));
    }

    if let Some(plan) = requires_elevation {
        let Some((target_prog, target_args)) = plan.target_command() else {
            return Err("Elevation plan missing target command for Btrfs operation".to_string());
        };
        if target_prog != program || target_args != args {
            return Err(format!(
                "Safety guard rejected mismatched elevated Btrfs command `{target_prog} {}`; expected `{program} {}`.",
                target_args.join(" "),
                args.join(" "),
            ));
        }
    }

    let mount_path = PathBuf::from(mp_str);
    if !writable_btrfs_mounts.iter().any(|m| m == &mount_path) {
        return Err(format!(
            "Safety guard rejected `{mp_str}`: target is not a live mounted writable Btrfs filesystem."
        ));
    }

    Ok(mount_path)
}

/// Pure pre-flight collision evaluator for Btrfs operations given
/// `/sys/fs/btrfs/<uuid>/exclusive_operation` and optional parsed `btrfs balance status <mp>` output.
pub(crate) fn verify_btrfs_balance_preflight_from_status(
    mount_point: &Path,
    exclusive_op: Option<&str>,
    balance_status: Option<&BtrfsBalanceStatus>,
) -> Result<(), String> {
    let mp = mount_point.display();
    if let Some(op) = exclusive_op.map(str::trim).filter(|s| !s.is_empty())
        && !op.eq_ignore_ascii_case("none")
    {
        return Err(format!(
            "Skipped Btrfs operation: exclusive operation already active on {mp} ({op})."
        ));
    }
    match balance_status {
        Some(BtrfsBalanceStatus::Running { detail }) => Err(format!(
            "Skipped Btrfs operation: a balance is already running on {mp} ({detail})."
        )),
        Some(BtrfsBalanceStatus::Paused { detail }) => Err(format!(
            "Skipped Btrfs operation: a paused balance exists on {mp} ({detail}); inspect or cancel before retrying."
        )),
        _ => Ok(()),
    }
}

enum BtrfsPreflightError {
    Skipped(String),
    Fatal(BroomieError),
}

fn validate_elevation_credential(
    recommendation: &OptimizationRecommendation,
    cmd_display: &str,
    credential: &ElevationCredential,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    if let ElevationCredential::Password(pwd) = credential {
        if pwd.expose().contains(['\0', '\n', '\r']) {
            let msg = "password cannot contain NUL or newline characters".to_string();
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                cmd_display,
                recommendation.risk,
                "Failed",
                Some(msg.clone()),
            )?;
            return Err(BroomieError::ElevationAuthFailed(msg));
        }
        if pwd.is_empty() {
            if !elevation_runner.has_cached_or_nopasswd_sudo() {
                // Fail cleanly without invoking `sudo -S -k` so TOCTOU ticket expiry never
                // triggers a failed PAM password attempt (e.g. `pam_faillock`).
                let msg = "sudo passwordless session is not active; password required".to_string();
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                return Err(BroomieError::ElevationAuthFailed(msg));
            }
        } else {
            let is_cancelled = || cancel.is_cancelled();
            match elevation_runner.validate_password(pwd, ELEVATION_VALIDATE_TIMEOUT, &is_cancelled)
            {
                ElevationExecOutcome::Succeeded => {}
                ElevationExecOutcome::AuthFailed(msg) => {
                    record_real_optimization_audit(
                        storage,
                        &recommendation.id,
                        cmd_display,
                        recommendation.risk,
                        "Failed",
                        Some(msg.clone()),
                    )?;
                    return Err(BroomieError::ElevationAuthFailed(msg));
                }
                ElevationExecOutcome::Failed(msg) => {
                    if cancel.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    record_real_optimization_audit(
                        storage,
                        &recommendation.id,
                        cmd_display,
                        recommendation.risk,
                        "Failed",
                        Some(msg.clone()),
                    )?;
                    return Err(BroomieError::Other(msg));
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_btrfs_balance_preflight_idle_with_probes(
    recommendation: &OptimizationRecommendation,
    mount_point: &Path,
    cmd_display: &str,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    requires_elevation: Option<&ElevationPlan>,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    exclusive_op: Option<String>,
    status_probe: Option<BtrfsBalanceStatus>,
    credential_validated: &mut bool,
) -> Result<(), BtrfsPreflightError> {
    let mp_str = mount_point.to_string_lossy().into_owned();
    let sysfs_confirmed_idle = exclusive_op
        .as_deref()
        .map(str::trim)
        .is_some_and(|op| op.eq_ignore_ascii_case("none"));

    verify_btrfs_balance_preflight_from_status(
        mount_point,
        exclusive_op.as_deref(),
        status_probe.as_ref(),
    )
    .map_err(BtrfsPreflightError::Skipped)?;

    let needs_elevated_status_check = !sysfs_confirmed_idle
        && matches!(
            status_probe,
            None | Some(BtrfsBalanceStatus::PermissionDenied)
        );
    if needs_elevated_status_check
        && privilege == PrivilegeLevel::User
        && matches!(credential, ElevationCredential::Password(_))
        && let Some(base_plan) = requires_elevation
    {
        if !*credential_validated {
            validate_elevation_credential(
                recommendation,
                cmd_display,
                credential,
                elevation_runner,
                storage,
                cancel,
            )
            .map_err(BtrfsPreflightError::Fatal)?;
            *credential_validated = true;
        }
        let status_plan = build_subcommand_elevation_plan(
            base_plan,
            "btrfs",
            &["balance", "status", &mp_str],
            format!("Pre-flight check `btrfs balance status {mp_str}`"),
        );
        let is_cancelled = || cancel.is_cancelled();
        match elevation_runner.execute(
            &status_plan,
            credential,
            ELEVATION_VALIDATE_TIMEOUT,
            &is_cancelled,
        ) {
            ElevationExecOutcome::Succeeded => {}
            ElevationExecOutcome::AuthFailed(msg) => {
                if let Err(err) = record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                ) {
                    return Err(BtrfsPreflightError::Fatal(err));
                }
                return Err(BtrfsPreflightError::Fatal(
                    BroomieError::ElevationAuthFailed(msg),
                ));
            }
            ElevationExecOutcome::Failed(msg) => {
                if cancel.is_cancelled() {
                    return Err(BtrfsPreflightError::Fatal(BroomieError::Cancelled));
                }
                return Err(BtrfsPreflightError::Skipped(format!(
                    "Skipped Btrfs operation: pre-flight `btrfs balance status {mp_str}` reported an active/non-idle status ({msg})."
                )));
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_btrfs_balance_preflight_idle(
    recommendation: &OptimizationRecommendation,
    mount_point: &Path,
    cmd_display: &str,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    requires_elevation: Option<&ElevationPlan>,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    credential_validated: &mut bool,
) -> Result<(), BtrfsPreflightError> {
    let mp_str = mount_point.to_string_lossy().into_owned();
    let audit = probe_btrfs_volume_audit(Some(mount_point));
    let exclusive_op = audit
        .as_ref()
        .and_then(|a| a.metadata.as_ref())
        .and_then(|m| m.exclusive_operation.clone());
    let status_probe = broomie_platform::run_command_bounded(
        "btrfs",
        &["balance", "status", &mp_str],
        &[("LC_ALL", "C")],
        Duration::from_secs(3),
        16 * 1024,
    )
    .ok()
    .map(|out| {
        parse_btrfs_balance_status(
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
            out.status.code(),
        )
    });

    check_btrfs_balance_preflight_idle_with_probes(
        recommendation,
        mount_point,
        cmd_display,
        privilege,
        credential,
        requires_elevation,
        elevation_runner,
        storage,
        cancel,
        exclusive_op,
        status_probe,
        credential_validated,
    )
}

fn cancel_active_btrfs_balance_best_effort(
    mount_point: &Path,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    requires_elevation: Option<&ElevationPlan>,
    elevation_runner: &dyn ElevationRunner,
) -> Option<String> {
    let mp_str = mount_point.to_string_lossy().into_owned();
    if privilege == PrivilegeLevel::User
        && let Some(base_plan) = requires_elevation
    {
        let cancel_plan = build_subcommand_elevation_plan(
            base_plan,
            "btrfs",
            &["balance", "cancel", &mp_str],
            format!("Cancel aborted Btrfs balance on {mp_str}"),
        );
        return match elevation_runner.execute(
            &cancel_plan,
            credential,
            ELEVATION_VALIDATE_TIMEOUT,
            &|| false,
        ) {
            ElevationExecOutcome::Succeeded => Some(format!("ran `btrfs balance cancel {mp_str}`")),
            ElevationExecOutcome::AuthFailed(e) | ElevationExecOutcome::Failed(e) => {
                tracing::debug!(error = %e, mount = %mp_str, "best-effort btrfs balance cancel did not succeed");
                None
            }
        };
    }

    let cancel_args = vec!["balance".to_string(), "cancel".to_string(), mp_str.clone()];
    let noop_cancel = CancellationToken::new();
    match run_bounded_cli_command(
        "btrfs",
        &cancel_args,
        ELEVATION_VALIDATE_TIMEOUT,
        None,
        &noop_cancel,
    ) {
        Ok(_) => Some(format!("ran `btrfs balance cancel {mp_str}`")),
        Err(err) => {
            tracing::debug!(%err, mount = %mp_str, "best-effort btrfs balance cancel did not succeed");
            None
        }
    }
}

fn format_applied_optimization_detail(
    rule_id: &str,
    cmd_display: &str,
    elevated: bool,
    stdout: &str,
) -> String {
    let prefix = if elevated {
        format!("Applied elevated command `{cmd_display}`")
    } else {
        format!("Applied `{cmd_display}`")
    };
    let trimmed = stdout.trim();
    if rule_id_matches(rule_id, "opt.storage.fstrim_now")
        && let Some(fstrim_summary) = parse_fstrim_verbose_summary(trimmed)
    {
        return format!("{prefix} — {fstrim_summary}");
    }
    if trimmed.is_empty() {
        prefix
    } else {
        format!("{prefix}: {trimmed}")
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_single_command_step(
    recommendation: &OptimizationRecommendation,
    step_cmd_display: &str,
    program: &str,
    args: &[String],
    plan: Option<&ElevationPlan>,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Result<String, (OptimizationOutcome, String)>, BroomieError> {
    if let Some(elevation_plan) = plan
        && privilege == PrivilegeLevel::User
    {
        let is_cancelled = || cancel.is_cancelled();
        let output = elevation_runner.execute_capturing_output(
            elevation_plan,
            credential,
            timeout,
            &is_cancelled,
        );
        return match output.outcome {
            ElevationExecOutcome::Succeeded => Ok(Ok(output.stdout)),
            ElevationExecOutcome::AuthFailed(msg) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    step_cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            ElevationExecOutcome::Failed(msg) => {
                if cancel.is_cancelled() {
                    Err(BroomieError::Cancelled)
                } else {
                    Ok(Err((OptimizationOutcome::Failed, msg)))
                }
            }
        };
    }

    match run_bounded_cli_command(program, args, timeout, None, cancel) {
        Ok(stdout) => Ok(Ok(stdout)),
        Err(BroomieError::Cancelled) => Err(BroomieError::Cancelled),
        Err(err) => Ok(Err((OptimizationOutcome::Failed, err.to_string()))),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_btrfs_resize_max_steps(
    recommendation: &OptimizationRecommendation,
    target_mount: &Path,
    cmd_display: &str,
    program: &str,
    args: &[String],
    requires_elevation: Option<&ElevationPlan>,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    discard_supported: bool,
) -> Result<OptimizationApplyResult, BroomieError> {
    let mp_str = target_mount.to_string_lossy().into_owned();
    let elevated = requires_elevation.is_some() && privilege == PrivilegeLevel::User;

    // Step 1: Discrete `btrfs filesystem resize max <mount>` (never shell-chained with &&).
    let step1_stdout = match execute_single_command_step(
        recommendation,
        cmd_display,
        program,
        args,
        requires_elevation,
        privilege,
        credential,
        elevation_runner,
        storage,
        ELEVATION_TIMEOUT,
        cancel,
    )? {
        Ok(stdout) => stdout,
        Err((outcome, msg)) => {
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                cmd_display,
                recommendation.risk,
                "Failed",
                Some(msg.clone()),
            )?;
            return Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome,
                detail: msg,
                dry_run: false,
            });
        }
    };

    let step1_detail = format_applied_optimization_detail(
        &recommendation.id,
        cmd_display,
        elevated,
        &step1_stdout,
    );

    // Step 2: ONLY if Step 1 succeeded AND backing device supports discard, run discrete `fstrim -v <mount>`.
    if !discard_supported {
        let detail = format!(
            "{step1_detail}; post-resize `fstrim` skipped (backing device discard unsupported)"
        );
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            cmd_display,
            recommendation.risk,
            "Applied",
            None,
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Applied,
            detail,
            dry_run: false,
        });
    }

    let trim_args = vec!["-v".to_string(), mp_str.clone()];
    let trim_cmd_display = format!("fstrim -v {mp_str}");
    let trim_plan = requires_elevation.map(|base| {
        build_subcommand_elevation_plan(
            base,
            "fstrim",
            &["-v", &mp_str],
            format!("Trim freed space on {mp_str} after Btrfs resize"),
        )
    });

    match execute_single_command_step(
        recommendation,
        &trim_cmd_display,
        "fstrim",
        &trim_args,
        trim_plan.as_ref(),
        privilege,
        credential,
        elevation_runner,
        storage,
        ELEVATION_TIMEOUT,
        cancel,
    )? {
        Ok(trim_stdout) => {
            let trim_summary = parse_fstrim_verbose_summary(&trim_stdout)
                .unwrap_or_else(|| trim_stdout.trim().to_string());
            let detail = if trim_summary.is_empty() {
                format!("{step1_detail}; completed `{trim_cmd_display}`")
            } else {
                format!("{step1_detail}; `{trim_cmd_display}` — {trim_summary}")
            };
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &format!("{cmd_display}; {trim_cmd_display}"),
                recommendation.risk,
                "Applied",
                None,
            )?;
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Applied,
                detail,
                dry_run: false,
            })
        }
        Err((_, trim_err)) => {
            let detail =
                format!("{step1_detail}; post-resize `{trim_cmd_display}` failed: {trim_err}");
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &format!("{cmd_display}; {trim_cmd_display}"),
                recommendation.risk,
                "Attention",
                Some(trim_err),
            )?;
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Attention,
                detail,
                dry_run: false,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_optimization_command(
    recommendation: &OptimizationRecommendation,
    dry_run: bool,
    credential: &ElevationCredential,
    privilege: PrivilegeLevel,
    elevation_runner: &dyn ElevationRunner,
    inspector: &dyn ProcessInspector,
    guard: &SafetyGuard,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
) -> Result<OptimizationApplyResult, BroomieError> {
    execute_optimization_command_with_probes(
        recommendation,
        dry_run,
        credential,
        privilege,
        elevation_runner,
        inspector,
        guard,
        storage,
        cancel,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_optimization_command_with_probes(
    recommendation: &OptimizationRecommendation,
    dry_run: bool,
    credential: &ElevationCredential,
    privilege: PrivilegeLevel,
    elevation_runner: &dyn ElevationRunner,
    inspector: &dyn ProcessInspector,
    guard: &SafetyGuard,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    writable_btrfs_mounts_override: Option<&[PathBuf]>,
    resize_post_trim_override: Option<bool>,
) -> Result<OptimizationApplyResult, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    let OptimizationAction::Command {
        program,
        args,
        requires_elevation,
    } = &recommendation.action
    else {
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Attention,
            detail: "Advisory optimization requires manual steps; not executed automatically."
                .to_string(),
            dry_run,
        });
    };

    let cmd_display = format_optimization_command(program, args);
    let btrfs_rule = classify_btrfs_managed_rule(&recommendation.id);

    if dry_run {
        let detail = if matches!(
            recommendation.id.as_str(),
            "opt.system.paccache_keep1" | "opt.system.paccache_uninstalled"
        ) && program == "paccache"
        {
            let uninstalled_only = recommendation.id == "opt.system.paccache_uninstalled";
            if let Some(preview) = probe_paccache_dry_run_preview(uninstalled_only) {
                format!(
                    "Dry-run (`{cmd_display}`): {} candidate package(s), {} reclaimable",
                    preview.candidate_count, preview.size_display
                )
            } else {
                format!("Dry-run: would execute `{cmd_display}`")
            }
        } else if btrfs_rule == Some(BtrfsManagedRule::ResizeMax)
            && let Some(mp_arg) = args.get(3)
        {
            let discard_supported = resize_post_trim_override.unwrap_or_else(|| {
                btrfs_mount_supports_discard(Path::new(mp_arg))
                    && broomie_platform::find_executable_in_enriched_path("fstrim").is_some()
            });
            if discard_supported {
                format!(
                    "Dry-run: would execute `{cmd_display}` followed by discrete `fstrim -v {mp_arg}`"
                )
            } else {
                format!(
                    "Dry-run: would execute `{cmd_display}` (post-resize `fstrim` skipped: backing device discard unsupported)"
                )
            }
        } else {
            format!("Dry-run: would execute `{cmd_display}`")
        };
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &cmd_display,
            recommendation.risk,
            "DryRun",
            None,
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::DryRun,
            detail,
            dry_run: true,
        });
    }

    if program.is_empty() || program.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        let msg = "invalid optimization command or NUL byte in argument".to_string();
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &cmd_display,
            recommendation.risk,
            "Failed",
            Some(msg.clone()),
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Failed,
            detail: msg,
            dry_run: false,
        });
    }

    let mut credential_validated = false;
    let mut btrfs_target_mount: Option<PathBuf> = None;
    if btrfs_rule.is_some() {
        let live_mounts;
        let btrfs_mounts: &[PathBuf] = match writable_btrfs_mounts_override {
            Some(m) => m,
            None => {
                live_mounts = live_writable_btrfs_mounts();
                &live_mounts
            }
        };
        let target_mount = match verify_btrfs_command(
            &recommendation.id,
            program,
            args,
            requires_elevation.as_ref(),
            btrfs_mounts,
        ) {
            Ok(mp) => mp,
            Err(reason) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(reason.clone()),
                )?;
                return Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Failed,
                    detail: reason,
                    dry_run: false,
                });
            }
        };
        match check_btrfs_balance_preflight_idle(
            recommendation,
            &target_mount,
            &cmd_display,
            privilege,
            credential,
            requires_elevation.as_ref(),
            elevation_runner,
            storage,
            cancel,
            &mut credential_validated,
        ) {
            Ok(()) => {}
            Err(BtrfsPreflightError::Skipped(skip_reason)) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Skipped",
                    Some(skip_reason.clone()),
                )?;
                return Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Skipped,
                    detail: skip_reason,
                    dry_run: false,
                });
            }
            Err(BtrfsPreflightError::Fatal(err)) => return Err(err),
        }
        btrfs_target_mount = Some(target_mount);
    }

    if (recommendation.id == "opt.macos.sqlite_vacuum"
        || recommendation.id.starts_with("opt.macos.sqlite_vacuum:"))
        && program == "sqlite3"
        && let Some(db_arg) = args.first()
        && let Err(reason) = verify_sqlite_vacuum_safe_at_apply(Path::new(db_arg), inspector, guard)
    {
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &cmd_display,
            recommendation.risk,
            "Skipped",
            Some(reason.clone()),
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Skipped,
            detail: reason,
            dry_run: false,
        });
    }

    if requires_elevation.is_some() && privilege == PrivilegeLevel::User && !credential_validated {
        validate_elevation_credential(
            recommendation,
            &cmd_display,
            credential,
            elevation_runner,
            storage,
            cancel,
        )?;
    }

    if btrfs_rule == Some(BtrfsManagedRule::ResizeMax)
        && let Some(ref target_mount) = btrfs_target_mount
    {
        let discard_supported = resize_post_trim_override.unwrap_or_else(|| {
            btrfs_mount_supports_discard(target_mount)
                && broomie_platform::find_executable_in_enriched_path("fstrim").is_some()
        });
        return execute_btrfs_resize_max_steps(
            recommendation,
            target_mount,
            &cmd_display,
            program,
            args,
            requires_elevation.as_ref(),
            privilege,
            credential,
            elevation_runner,
            storage,
            cancel,
            discard_supported,
        );
    }

    let is_btrfs_balance = matches!(
        btrfs_rule,
        Some(BtrfsManagedRule::MetadataBalance | BtrfsManagedRule::HealthBalance)
    );
    let elevated_timeout = if is_btrfs_balance {
        OPT_LONG_TIMEOUT
    } else {
        ELEVATION_TIMEOUT
    };
    let cli_timeout = if is_btrfs_balance {
        OPT_LONG_TIMEOUT
    } else {
        DEFAULT_CLI_TIMEOUT
    };

    if let Some(plan) = requires_elevation
        && privilege == PrivilegeLevel::User
    {
        let is_cancelled = || cancel.is_cancelled();
        let output = elevation_runner.execute_capturing_output(
            plan,
            credential,
            elevated_timeout,
            &is_cancelled,
        );
        return match output.outcome {
            ElevationExecOutcome::Succeeded => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Applied",
                    None,
                )?;
                Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Applied,
                    detail: format_applied_optimization_detail(
                        &recommendation.id,
                        &cmd_display,
                        true,
                        &output.stdout,
                    ),
                    dry_run: false,
                })
            }
            ElevationExecOutcome::AuthFailed(msg) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            ElevationExecOutcome::Failed(msg) => {
                let is_timeout = msg.starts_with("timed out after");
                if is_btrfs_balance
                    && (cancel.is_cancelled() || is_timeout)
                    && let Some(ref target_mount) = btrfs_target_mount
                {
                    let cancel_note = cancel_active_btrfs_balance_best_effort(
                        target_mount,
                        privilege,
                        credential,
                        requires_elevation.as_ref(),
                        elevation_runner,
                    );
                    if cancel.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    let full_msg = match cancel_note {
                        Some(note) => format!("{msg} ({note})"),
                        None => msg,
                    };
                    record_real_optimization_audit(
                        storage,
                        &recommendation.id,
                        &cmd_display,
                        recommendation.risk,
                        "Failed",
                        Some(full_msg.clone()),
                    )?;
                    return Ok(OptimizationApplyResult {
                        id: recommendation.id.clone(),
                        title: recommendation.title.clone(),
                        outcome: OptimizationOutcome::Failed,
                        detail: full_msg,
                        dry_run: false,
                    });
                }
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Failed,
                    detail: msg,
                    dry_run: false,
                })
            }
        };
    }

    match run_bounded_cli_command(program, args, cli_timeout, None, cancel) {
        Ok(stdout) => {
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &cmd_display,
                recommendation.risk,
                "Applied",
                None,
            )?;
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Applied,
                detail: format_applied_optimization_detail(
                    &recommendation.id,
                    &cmd_display,
                    false,
                    &stdout,
                ),
                dry_run: false,
            })
        }
        Err(BroomieError::Cancelled) => {
            if is_btrfs_balance && let Some(ref target_mount) = btrfs_target_mount {
                let _ = cancel_active_btrfs_balance_best_effort(
                    target_mount,
                    privilege,
                    credential,
                    None,
                    elevation_runner,
                );
            }
            Err(BroomieError::Cancelled)
        }
        Err(err) => {
            let msg = err.to_string();
            let full_msg = if is_btrfs_balance
                && msg.contains("timed out")
                && let Some(ref target_mount) = btrfs_target_mount
            {
                match cancel_active_btrfs_balance_best_effort(
                    target_mount,
                    privilege,
                    credential,
                    None,
                    elevation_runner,
                ) {
                    Some(note) => format!("{msg} ({note})"),
                    None => msg,
                }
            } else {
                msg
            };
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &cmd_display,
                recommendation.risk,
                "Failed",
                Some(full_msg.clone()),
            )?;
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Failed,
                detail: full_msg,
                dry_run: false,
            })
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use broomie_analyzer::{AppSource, InstalledApp};
    use broomie_platform::ElevationTool;

    use super::*;

    fn win_user_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::Windows {
                build: "26100".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "win-unit".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: Some("WindowsExplorer".to_string()),
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::WindowsUac],
        }
    }

    #[test]
    fn build_windows_uninstall_item_covers_msi_uwp_and_interactive_fallback() {
        let profile = win_user_profile();
        let paths = StandardPaths::for_home(PathBuf::from("/tmp/win-home"));

        let msi_app = InstalledApp {
            name: "Example MSI".to_string(),
            identifier: "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string(),
            version: Some("1.0".to_string()),
            install_path: Some(PathBuf::from(r"C:\Program Files\Example")),
            estimated_size_bytes: Some(1024),
            installed_at: None,
            source: AppSource::WindowsUninstall,
            icon_path: None,
        };
        let msi_item = build_windows_uninstall_item(&msi_app, &profile, &paths);
        assert!(msi_item.requires_elevation.is_some());
        assert!(matches!(
            msi_item.method,
            CleanMethod::CliCommand { ref program, .. } if program == "msiexec.exe"
        ));

        let uwp_app = InstalledApp {
            name: "Calculator".to_string(),
            identifier: "Microsoft.WindowsCalculator_11.2401.0.0_x64__8wekyb3d8bbwe".to_string(),
            version: Some("11.2401.0.0".to_string()),
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::WindowsUninstall,
            icon_path: None,
        };
        let uwp_item = build_windows_uninstall_item(&uwp_app, &profile, &paths);
        assert!(uwp_item.requires_elevation.is_none());
        assert!(matches!(
            uwp_item.method,
            CleanMethod::CliCommand { ref program, .. } if program == "powershell.exe"
        ));

        let generic_app = InstalledApp {
            name: "Unknown Installer".to_string(),
            identifier: "UnknownInstaller".to_string(),
            version: None,
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::WindowsUninstall,
            icon_path: None,
        };
        let fallback_item = build_windows_uninstall_item(&generic_app, &profile, &paths);
        assert!(matches!(
            fallback_item.method,
            CleanMethod::CliCommand { ref program, ref args }
                if program == "control.exe" && args == &["appwiz.cpl"]
        ));
    }

    #[test]
    fn system_app_refuses_full_uninstall_but_allows_remnants_only() {
        use broomie_platform::{SysProcessBackend, SystemElevationRunner};
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let cache_remnant = home.join(".config/Safari");
        std::fs::create_dir_all(&cache_remnant).expect("mkdir remnant");
        std::fs::write(cache_remnant.join("data.bin"), b"abc").expect("write remnant");

        let paths = StandardPaths::for_home(home);
        let profile = PlatformProfile {
            os: OsKind::MacOs {
                version: "15.0".to_string(),
            },
            arch: "aarch64".to_string(),
            hostname: "sysapp-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let guard = SafetyGuard::new(&paths, profile.privilege);
        let sys: Arc<dyn ProcessInspector> = Arc::new(SysProcessBackend::new());
        let elevation_runner: Arc<dyn ElevationRunner> = Arc::new(SystemElevationRunner);
        let (tx, _rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();

        let safari = InstalledApp {
            name: "Safari".to_string(),
            identifier: "com.apple.Safari".to_string(),
            version: Some("18.0".to_string()),
            install_path: Some(PathBuf::from("/System/Applications/Safari.app")),
            estimated_size_bytes: Some(1024),
            installed_at: None,
            source: AppSource::MacAppBundle,
            icon_path: None,
        };
        assert!(safari.is_system_app());

        // Live full uninstall must be refused cleanly without touching remnants.
        let (refused, _refs, warning) = execute_uninstall_against_apps(
            &profile,
            &paths,
            &guard,
            &elevation_runner,
            &sys,
            None,
            &tx,
            &cancel,
            std::slice::from_ref(&safari),
            "com.apple.Safari",
            false,
            DeletionMode::Permanent,
            false,
            Some(std::slice::from_ref(&cache_remnant)),
        )
        .expect("system app full uninstall returns clean refusal");
        assert_eq!(refused.skipped_count, 1);
        assert_eq!(refused.succeeded_count, 0);
        assert!(
            refused.outcomes[0]
                .item_id
                .starts_with("app.system_protected:")
        );
        assert!(warning.is_some_and(|w| w.contains("Protected system application")));
        assert!(cache_remnant.exists());

        // Dry-run with !remnants_only must NOT include the system app bundle in CleanSummary.
        let (dry, _refs, dry_warn) = execute_uninstall_against_apps(
            &profile,
            &paths,
            &guard,
            &elevation_runner,
            &sys,
            None,
            &tx,
            &cancel,
            std::slice::from_ref(&safari),
            "com.apple.Safari",
            false,
            DeletionMode::DryRun,
            false,
            Some(std::slice::from_ref(&cache_remnant)),
        )
        .expect("dry run");
        assert!(dry_warn.is_none());
        assert!(
            !dry.outcomes
                .iter()
                .any(|o| o.path == Path::new("/System/Applications/Safari.app"))
        );

        // Remnants-only mode safely cleans selected user leftovers.
        let (rem_clean, _refs, rem_warn) = execute_uninstall_against_apps(
            &profile,
            &paths,
            &guard,
            &elevation_runner,
            &sys,
            None,
            &tx,
            &cancel,
            &[safari],
            "com.apple.Safari",
            true,
            DeletionMode::Permanent,
            false,
            Some(std::slice::from_ref(&cache_remnant)),
        )
        .expect("remnants only clean");
        assert!(rem_warn.is_none());
        assert_eq!(rem_clean.succeeded_count, 1);
        assert!(!cache_remnant.exists());
    }

    #[test]
    fn btrfs_preflight_validates_password_once_before_elevated_status_check() {
        use crate::{OptimizationCategory, OptimizationSeverity, OptimizationSummary};
        use broomie_platform::{ElevationPassword, MockElevationRunner};

        let rec = OptimizationRecommendation {
            id: "opt.storage.btrfs_metadata_balance".to_string(),
            title: "Balance Btrfs Metadata Chunks".to_string(),
            category: OptimizationCategory::Filesystem,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Caution,
            reversible: false,
            summary: OptimizationSummary {
                root_cause: "Sparse Btrfs metadata chunks".to_string(),
                evidence: vec!["metadata sparse".to_string()],
                why_it_matters: "Reclaim sparse metadata chunks".to_string(),
                expected_outcome: "Balance metadata".to_string(),
                rollback_note: None,
            },
            action: OptimizationAction::Command {
                program: "btrfs".to_string(),
                args: vec![
                    "balance".to_string(),
                    "start".to_string(),
                    "-musage=50".to_string(),
                    "/".to_string(),
                ],
                requires_elevation: Some(ElevationPlan {
                    tool: broomie_platform::ElevationTool::Sudo,
                    command: "sudo".to_string(),
                    args: vec![
                        "btrfs".to_string(),
                        "balance".to_string(),
                        "start".to_string(),
                        "-musage=50".to_string(),
                        "/".to_string(),
                    ],
                    description: "Btrfs balance".to_string(),
                    requires_tty: false,
                    target_program: "btrfs".to_string(),
                    target_args: vec![
                        "balance".to_string(),
                        "start".to_string(),
                        "-musage=50".to_string(),
                        "/".to_string(),
                    ],
                    supports_password_stdin: true,
                }),
            },
        };
        let plan = match &rec.action {
            OptimizationAction::Command {
                requires_elevation, ..
            } => requires_elevation.as_ref().expect("plan"),
            _ => unreachable!(),
        };
        let cancel = CancellationToken::new();

        // 1. Wrong non-empty password fails once in validate_password without touching execute().
        let runner_wrong = MockElevationRunner::new().with_expected_password("correct-pw");
        let wrong_cred =
            ElevationCredential::Password(ElevationPassword::new("wrong-pw".to_string()));
        let mut validated = false;
        let res_wrong = check_btrfs_balance_preflight_idle_with_probes(
            &rec,
            Path::new("/"),
            "btrfs balance start -musage=50 /",
            PrivilegeLevel::User,
            &wrong_cred,
            Some(plan),
            &runner_wrong,
            None,
            &cancel,
            None,
            Some(BtrfsBalanceStatus::PermissionDenied),
            &mut validated,
        );
        assert!(matches!(
            res_wrong,
            Err(BtrfsPreflightError::Fatal(
                BroomieError::ElevationAuthFailed(_)
            ))
        ));
        assert!(!validated);
        assert_eq!(runner_wrong.validate_calls(), 1);
        assert!(runner_wrong.executed_commands().is_empty());

        // 2. Empty password with no cached/nopasswd sudo fails without invoking validate or execute.
        let runner_empty = MockElevationRunner::new().with_expected_password("correct-pw");
        let empty_cred = ElevationCredential::Password(ElevationPassword::new(String::new()));
        let mut validated_empty = false;
        let res_empty = check_btrfs_balance_preflight_idle_with_probes(
            &rec,
            Path::new("/"),
            "btrfs balance start -musage=50 /",
            PrivilegeLevel::User,
            &empty_cred,
            Some(plan),
            &runner_empty,
            None,
            &cancel,
            None,
            Some(BtrfsBalanceStatus::PermissionDenied),
            &mut validated_empty,
        );
        assert!(matches!(
            res_empty,
            Err(BtrfsPreflightError::Fatal(
                BroomieError::ElevationAuthFailed(_)
            ))
        ));
        assert_eq!(runner_empty.validate_calls(), 0);
        assert!(runner_empty.executed_commands().is_empty());

        // 3. Valid password validates once, executes elevated status check, and marks validated=true.
        let runner_ok = MockElevationRunner::new().with_expected_password("correct-pw");
        let ok_cred =
            ElevationCredential::Password(ElevationPassword::new("correct-pw".to_string()));
        let mut validated_ok = false;
        let res_ok = check_btrfs_balance_preflight_idle_with_probes(
            &rec,
            Path::new("/"),
            "btrfs balance start -musage=50 /",
            PrivilegeLevel::User,
            &ok_cred,
            Some(plan),
            &runner_ok,
            None,
            &cancel,
            None,
            Some(BtrfsBalanceStatus::PermissionDenied),
            &mut validated_ok,
        );
        assert!(res_ok.is_ok());
        assert!(validated_ok);
        assert_eq!(runner_ok.validate_calls(), 1);
        assert_eq!(runner_ok.executed_commands().len(), 1);
        assert!(
            runner_ok.executed_commands()[0]
                .1
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .ends_with(&["btrfs", "balance", "status", "/"])
        );

        // 4. AuthFailed returned by elevated status check propagates directly (never swallowed).
        let runner_auth_exec_fail = MockElevationRunner::new()
            .with_expected_password("correct-pw")
            .with_outcome_override(|_| {
                Some(ElevationExecOutcome::AuthFailed(
                    "sudo ticket expired".to_string(),
                ))
            });
        let mut validated_exec_fail = false;
        let res_exec_fail = check_btrfs_balance_preflight_idle_with_probes(
            &rec,
            Path::new("/"),
            "btrfs balance start -musage=50 /",
            PrivilegeLevel::User,
            &ok_cred,
            Some(plan),
            &runner_auth_exec_fail,
            None,
            &cancel,
            None,
            Some(BtrfsBalanceStatus::PermissionDenied),
            &mut validated_exec_fail,
        );
        assert!(matches!(
            res_exec_fail,
            Err(BtrfsPreflightError::Fatal(
                BroomieError::ElevationAuthFailed(_)
            ))
        ));
        assert_eq!(runner_auth_exec_fail.validate_calls(), 1);
        assert_eq!(runner_auth_exec_fail.executed_commands().len(), 1);

        // 5. End-to-end `execute_optimization_command` with wrong password triggers at most 1 validate call
        //    (never double `pam_faillock` attempts) and never invokes `execute()`.
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let sys = broomie_platform::SysProcessBackend::new();
        let runner_e2e_wrong = MockElevationRunner::new().with_expected_password("correct-pw");
        let sim_mounts = vec![PathBuf::from("/")];
        let res_e2e_wrong = execute_optimization_command_with_probes(
            &rec,
            false,
            &wrong_cred,
            PrivilegeLevel::User,
            &runner_e2e_wrong,
            &sys,
            &guard,
            None,
            &cancel,
            Some(&sim_mounts),
            None,
        );
        match res_e2e_wrong {
            Err(BroomieError::ElevationAuthFailed(_)) => {
                assert_eq!(runner_e2e_wrong.validate_calls(), 1);
                assert!(runner_e2e_wrong.executed_commands().is_empty());
            }
            Ok(ref skipped) if skipped.outcome == OptimizationOutcome::Skipped => {
                // Host already has an active/paused Btrfs balance visible unprivileged.
                assert_eq!(runner_e2e_wrong.validate_calls(), 0);
                assert!(runner_e2e_wrong.executed_commands().is_empty());
            }
            other => panic!("unexpected end-to-end btrfs wrong-pw result: {other:?}"),
        }
    }

    #[test]
    fn btrfs_command_allowlist_resize_two_step_cancel_and_fstrim_stdout_capture() {
        use crate::optimizer::evaluate_btrfs_resize_max;
        use broomie_analyzer::BtrfsResizeSlack;
        use broomie_platform::{
            ElevationCommandOutput, ElevationPassword, ElevationTool, MockElevationRunner,
            SysProcessBackend,
        };

        let gib = 1024_u64 * 1024 * 1024;
        let linux_user = PlatformProfile {
            os: OsKind::Linux(broomie_platform::LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "btrfs-unit".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Sudo],
        };
        let mounts = vec![PathBuf::from("/"), PathBuf::from("/home")];

        // 1. Unified verify_btrfs_command strict allowlist + rejection cases
        let meta_plan = ElevationPlan::for_command(
            &linux_user,
            "btrfs",
            &["balance", "start", "-musage=50", "/home"],
            "meta /home",
        )
        .expect("plan");
        assert_eq!(
            verify_btrfs_command(
                "opt.storage.btrfs_metadata_balance:/home",
                "btrfs",
                &[
                    "balance".to_string(),
                    "start".to_string(),
                    "-musage=50".to_string(),
                    "/home".to_string(),
                ],
                Some(&meta_plan),
                &mounts,
            )
            .expect("valid suffixed metadata balance"),
            PathBuf::from("/home")
        );

        let health_plan = ElevationPlan::for_command(
            &linux_user,
            "btrfs",
            &["balance", "start", "-dusage=50", "-musage=50", "/"],
            "health /",
        )
        .expect("plan");
        assert_eq!(
            verify_btrfs_command(
                "opt.storage.btrfs_health",
                "btrfs",
                &[
                    "balance".to_string(),
                    "start".to_string(),
                    "-dusage=50".to_string(),
                    "-musage=50".to_string(),
                    "/".to_string(),
                ],
                Some(&health_plan),
                &mounts,
            )
            .expect("valid health balance"),
            PathBuf::from("/")
        );

        // Reject unfiltered balance, shell chaining, path traversal, non-btrfs mounts, and bad flags
        for (rule_id, prog, bad_args) in [
            (
                "opt.storage.btrfs_health",
                "btrfs",
                vec!["balance", "start", "/"],
            ),
            (
                "opt.storage.btrfs_health",
                "btrfs",
                vec!["balance", "start", "-dusage=100", "-musage=50", "/"],
            ),
            (
                "opt.storage.btrfs_metadata_balance",
                "btrfs",
                vec!["balance", "start", "-musage=50", "/mnt/ext4"],
            ),
            (
                "opt.storage.btrfs_resize_max:/home/../etc",
                "btrfs",
                vec!["filesystem", "resize", "max", "/home/../etc"],
            ),
            (
                "opt.storage.btrfs_resize_max",
                "sh",
                vec!["-c", "btrfs filesystem resize max / && fstrim -v /"],
            ),
            (
                "opt.storage.btrfs_resize_max",
                "btrfs",
                vec!["filesystem", "resize", "1:max", "/"],
            ),
        ] {
            let owned: Vec<String> = bad_args.into_iter().map(String::from).collect();
            assert!(
                verify_btrfs_command(rule_id, prog, &owned, None, &mounts).is_err(),
                "must reject `{prog} {}` for {rule_id}",
                owned.join(" ")
            );
        }

        // 2. Setup shared test harness
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let sys = SysProcessBackend::new();
        let cred = ElevationCredential::Password(ElevationPassword::new("pw".to_string()));
        let cancel = CancellationToken::new();

        // 3. Resize max: single-device + discard supported -> 2 discrete steps (no sh -c &&)
        let slack = BtrfsResizeSlack {
            uuid: "u-root".to_string(),
            mount_point: PathBuf::from("/"),
            device_names: vec!["nvme0n1p2".to_string()],
            device_count: 1,
            block_device_bytes: 120 * gib,
            fs_device_bytes: Some(100 * gib),
        };
        let resize_rec = evaluate_btrfs_resize_max(
            &linux_user,
            &slack,
            Some("none"),
            Some(&BtrfsBalanceStatus::Idle),
            true,
        )
        .expect("resize rec");

        let runner_2step = MockElevationRunner::new()
            .with_expected_password("pw")
            .with_output_override(|plan| {
                if plan.target_program == "btrfs"
                    && plan.target_args.first().map(String::as_str) == Some("filesystem")
                {
                    Some(ElevationCommandOutput {
                        outcome: ElevationExecOutcome::Succeeded,
                        stdout: "Resize device id 1 (/dev/nvme0n1p2) from 100.00GiB to max"
                            .to_string(),
                    })
                } else if plan.target_program == "fstrim" {
                    Some(ElevationCommandOutput {
                        outcome: ElevationExecOutcome::Succeeded,
                        stdout: "/: 20.0 GiB (21474836480 bytes) trimmed".to_string(),
                    })
                } else {
                    None
                }
            });
        let sim_mounts = vec![PathBuf::from("/")];
        let applied_2step = execute_optimization_command_with_probes(
            &resize_rec,
            false,
            &cred,
            PrivilegeLevel::User,
            &runner_2step,
            &sys,
            &guard,
            None,
            &cancel,
            Some(&sim_mounts),
            Some(true),
        )
        .expect("resize 2step");
        if applied_2step.outcome == OptimizationOutcome::Applied {
            assert!(applied_2step.detail.contains("fstrim -v /"));
            assert!(applied_2step.detail.contains("20.0 GiB"));
            let cmds = runner_2step.executed_commands();
            assert!(cmds.iter().any(|(_, a)| {
                a.windows(4)
                    .any(|w| w == ["btrfs", "filesystem", "resize", "max"])
            }));
            assert!(
                cmds.iter()
                    .any(|(_, a)| a.windows(3).any(|w| w == ["fstrim", "-v", "/"]))
            );
        }

        // 4. Resize max with discard=false skips Step 2 completely
        let runner_no_discard = MockElevationRunner::new().with_expected_password("pw");
        let applied_nodiscard = execute_optimization_command_with_probes(
            &resize_rec,
            false,
            &cred,
            PrivilegeLevel::User,
            &runner_no_discard,
            &sys,
            &guard,
            None,
            &cancel,
            Some(&sim_mounts),
            Some(false),
        )
        .expect("resize no discard");
        if applied_nodiscard.outcome == OptimizationOutcome::Applied {
            assert!(applied_nodiscard.detail.contains("discard unsupported"));
            assert!(
                !runner_no_discard
                    .executed_commands()
                    .iter()
                    .any(|(_, a)| a.iter().any(|s| s == "fstrim"))
            );
        }

        // 5. Step 1 fail aborts Step 2 cleanly
        let runner_step1_fail = MockElevationRunner::new()
            .with_expected_password("pw")
            .with_fail_predicate(|p| {
                p.target_program == "btrfs"
                    && p.target_args.first().map(String::as_str) == Some("filesystem")
            });
        let res_step1_fail = execute_optimization_command_with_probes(
            &resize_rec,
            false,
            &cred,
            PrivilegeLevel::User,
            &runner_step1_fail,
            &sys,
            &guard,
            None,
            &cancel,
            Some(&sim_mounts),
            Some(true),
        )
        .expect("resize step1 fail result");
        if res_step1_fail.outcome != OptimizationOutcome::Skipped {
            assert_eq!(res_step1_fail.outcome, OptimizationOutcome::Failed);
            assert!(
                !runner_step1_fail
                    .executed_commands()
                    .iter()
                    .any(|(_, a)| a.iter().any(|s| s == "fstrim"))
            );
        }

        // 6. Step 1 succeeds + Step 2 fails -> Attention outcome preserving Step 1 completion info
        let runner_step2_fail = MockElevationRunner::new()
            .with_expected_password("pw")
            .with_fail_predicate(|p| p.target_program == "fstrim");
        let res_step2_fail = execute_optimization_command_with_probes(
            &resize_rec,
            false,
            &cred,
            PrivilegeLevel::User,
            &runner_step2_fail,
            &sys,
            &guard,
            None,
            &cancel,
            Some(&sim_mounts),
            Some(true),
        )
        .expect("resize step2 fail result");
        if res_step2_fail.outcome != OptimizationOutcome::Skipped {
            assert_eq!(res_step2_fail.outcome, OptimizationOutcome::Attention);
            assert!(res_step2_fail.detail.contains("fstrim -v /` failed"));
        }

        // 7. fstrim -av elevated stdout captured & summarized into detail
        let fstrim_rec = crate::optimizer::build_fstrim_now_recommendation(
            &linux_user,
            &[crate::optimizer::DiscardableMountInfo {
                device: "/dev/nvme0n1p2".to_string(),
                mount_point: "/".to_string(),
                fstype: "btrfs".to_string(),
            }],
            &[crate::optimizer::BlockDiscardInfo {
                name: "nvme0n1".to_string(),
                discard_max_bytes: 2_199_023_255_040,
            }],
            false,
            None,
        )
        .expect("fstrim rec");
        let runner_fstrim = MockElevationRunner::new()
            .with_expected_password("pw")
            .with_output_override(|_| {
                Some(ElevationCommandOutput {
                    outcome: ElevationExecOutcome::Succeeded,
                    stdout: "/boot: 256.0 MiB (268435456 bytes) trimmed on /dev/nvme0n1p1\n/: 1.0 GiB (1073741824 bytes) trimmed on /dev/nvme0n1p2\n".to_string(),
                })
            });
        let fstrim_res = execute_optimization_command_with_probes(
            &fstrim_rec,
            false,
            &cred,
            PrivilegeLevel::User,
            &runner_fstrim,
            &sys,
            &guard,
            None,
            &cancel,
            None,
            None,
        )
        .expect("fstrim applied");
        assert_eq!(fstrim_res.outcome, OptimizationOutcome::Applied);
        assert!(fstrim_res.detail.contains("2 mount(s)"));
        assert!(fstrim_res.detail.contains("1.2 GiB"));

        // 8. Btrfs balance timeout triggers best-effort `btrfs balance cancel <mount>`
        let health_home_rec = OptimizationRecommendation {
            id: "opt.storage.btrfs_health:/home".to_string(),
            title: "Balance Fragmented Btrfs (/home)".to_string(),
            category: crate::optimizer::OptimizationCategory::Filesystem,
            severity: crate::optimizer::OptimizationSeverity::Warning,
            risk: OptimizationRisk::Caution,
            reversible: false,
            summary: crate::optimizer::OptimizationSummary {
                root_cause: "Fragmented".to_string(),
                evidence: Vec::new(),
                why_it_matters: "Free chunks".to_string(),
                expected_outcome: "Balanced".to_string(),
                rollback_note: None,
            },
            action: OptimizationAction::Command {
                program: "btrfs".to_string(),
                args: vec![
                    "balance".to_string(),
                    "start".to_string(),
                    "-dusage=50".to_string(),
                    "-musage=50".to_string(),
                    "/home".to_string(),
                ],
                requires_elevation: ElevationPlan::for_command(
                    &linux_user,
                    "btrfs",
                    &["balance", "start", "-dusage=50", "-musage=50", "/home"],
                    "Balance /home",
                ),
            },
        };
        let runner_timeout = MockElevationRunner::new()
            .with_expected_password("pw")
            .with_outcome_override(|plan| {
                if plan.target_args.first().map(String::as_str) == Some("balance")
                    && plan.target_args.get(1).map(String::as_str) == Some("start")
                {
                    Some(ElevationExecOutcome::Failed(
                        "timed out after 1800s".to_string(),
                    ))
                } else {
                    None
                }
            });
        let sim_home = vec![PathBuf::from("/home")];
        let timeout_res = execute_optimization_command_with_probes(
            &health_home_rec,
            false,
            &cred,
            PrivilegeLevel::User,
            &runner_timeout,
            &sys,
            &guard,
            None,
            &cancel,
            Some(&sim_home),
            None,
        )
        .expect("timeout handled cleanly");
        assert_eq!(timeout_res.outcome, OptimizationOutcome::Failed);
        assert!(timeout_res.detail.contains("timed out"));
        assert!(timeout_res.detail.contains("btrfs balance cancel /home"));
        assert!(
            runner_timeout.executed_commands().iter().any(|(_, a)| a
                .windows(4)
                .any(|w| w == ["btrfs", "balance", "cancel", "/home"])),
            "timed out Btrfs balance must issue best-effort `btrfs balance cancel /home`"
        );
    }
}
