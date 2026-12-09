use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use broomie_analyzer::{
    AppRemnant, AppSource, BrowserExtensionInfo, BtrfsBalanceStatus, ConfigReference, InstalledApp,
    MachineBundle, McpSecurityAuditOptions, OrphanedAppEntry, OutdatedReport, SecretAuditOptions,
    StartupEntry, UpgradePlan, UpgradePolicy, audit_mcp_security, audit_persistence,
    audit_privacy_permissions, audit_secret_hygiene, audit_secret_hygiene_advanced,
    build_windows_reg_backup_command, collect_outdated_packages,
    collect_outdated_packages_with_meta, collect_writable_btrfs_uuid_mounts,
    deduplicate_worktree_dependency_dirs_live, diff_machine_bundles, export_machine_bundle,
    find_app_factory_reset_remnants, find_app_leftovers, find_app_remnants,
    find_forced_uninstall_remnants, find_orphaned_app_data, infer_windows_silent_uninstall_plan,
    is_personal_user_data_remnant, list_browser_extensions, list_installed_apps,
    list_startup_entries, migrate_mcp_secrets_to_keychain, official_uninstaller_warning,
    parse_btrfs_balance_status, plan_universal_upgrade_with_meta, probe_btrfs_volume_audit,
    scan_config_references, set_startup_enabled,
};
use broomie_cleaners::dev::vm_compact::is_valid_vm_instance_name;
use broomie_cleaners::{
    CleanItem, CleanMethod, CleanerCategory, RiskLevel, ScanContext, merge_whitelist_excludes,
};
use broomie_helper::{
    EbpfProbeMode, HelperClient, MACOS_HELPER_LABEL, SYSTEMD_HELPER_UNIT_NAME,
    WINDOWS_HELPER_SERVICE_NAME, WindowsHelperServicePlan, probe_ebpf_support,
    render_macos_sm_app_service_plan, render_systemd_unit, render_windows_service_install_plan,
    resolve_helper_socket_endpoint,
};
use broomie_platform::{
    ElevationCredential, ElevationExecOutcome, ElevationPlan, ElevationRunner, ElevationTool,
    OsKeychainBackend, OsKind, PlatformProfile, PrivilegeLevel, ProcessInspector, StandardPaths,
    probe_volume_sanitization_profile,
};
use broomie_recovery::{VaultConfig, VaultSnapshotItem, vault_protect_file_with_total};
#[cfg(unix)]
use broomie_storage::PrivacyRollbackRecord;
use broomie_storage::{AuditRecord, McpBaselineRecord, StorageDb, VaultEntryRecord};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::autostart::{AutoStartMode, autostart_status, set_autostart};
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
use crate::daemon::{
    DaemonUpdatePrepOutcome, check_daemon_busy_for_self_update, prepare_daemon_for_self_update,
    resolve_daemon_endpoint,
};
use crate::engine::monitor_agents::baseline_record_to_pinned;
use crate::engine::open_storage_or_read_only;
use crate::error::{BroomieError, SafetyError};
use crate::events::{
    CleanItemOutcome, CleanSummary, CoreEvent, HelperServiceStatus, VirusTotalHashVerdict,
};
use crate::optimizer::{
    OptimizationAction, OptimizationApplyResult, OptimizationOutcome, OptimizationRecommendation,
    OptimizationRegistry, OptimizationRisk, OptimizeContext, OsWslVhdxCompactRunner,
    WslVhdxCompactRunner, btrfs_mount_supports_discard, execute_wsl_vhdx_compaction_with_runner,
    parse_fstrim_verbose_summary, probe_paccache_dry_run_preview,
    verify_sqlite_vacuum_safe_at_apply,
};
use crate::plan::build_cleanup_plan;
use crate::proposal::{
    PROPOSAL_DEFAULT_TTL_SECS, ProposalVerifyStatus, SignedCleanupProposal,
    build_signed_cleanup_proposal, normalize_proposal_hash, proposal_from_storage_record,
    proposal_to_storage_record, verify_signed_cleanup_proposal,
};
use crate::safety::{
    DEFAULT_CLI_TIMEOUT, ELEVATION_TIMEOUT, ELEVATION_VALIDATE_TIMEOUT, SafetyGuard,
    clean_item_from_remnant, run_bounded_cli_command,
};
use crate::slim::{
    SlimExecutionOutcome, build_slim_execution_plan, execute_bundle_slim_with_runner,
    scan_universal_apps,
};
use crate::touchid::{
    TouchIdStatus, build_touchid_elevation_plan, inspect_touchid_status, render_sudo_local_with_tid,
};
use crate::update::{
    UpdateApplyResult, UpdatePackage, check_github_release_cached, host_dist_target_triple,
};
use crate::update_install::{
    SelfUpdateRequest, UpdateProgress, UpdateStage, detect_update_install_target,
    run_self_update_with_pre_swap,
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

    let use_elevated = items.iter().any(|i| i.requires_elevation.is_some());

    let progress_cb = |completed: usize, total: usize, freed_bytes: u64| {
        if let Err(err) = events_bg.try_send(CoreEvent::CleanProgress {
            completed,
            total,
            freed_bytes,
        }) {
            tracing::trace!(%err, "clean progress event dropped");
        }
    };

    let summary = if use_elevated {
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
            let exe_hint = match mode {
                AutoStartMode::Gui => crate::daemon::startup_exe(),
                AutoStartMode::Daemon | AutoStartMode::Sentinel => {
                    super::scan_clean::resolve_cli_exe_or_current()
                }
            };
            set_autostart(&profile, &paths, &exe_hint, enabled, mode)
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

        let uninstall_res = tokio::task::spawn_blocking(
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
        .map_err(|e| BroomieError::Other(format!("uninstall task join error: {e}")))?;

        let (summary, refs, official_warning) = match uninstall_res {
            Ok(ok) => ok,
            Err(BroomieError::ElevationAuthFailed(msg)) => {
                Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                return Err(BroomieError::ElevationAuthFailed(msg));
            }
            Err(err) => return Err(err),
        };

        if mode != DeletionMode::DryRun && summary.succeeded_count > 0 {
            self.invalidate_disk_scan_metrics();
        }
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
                execute_optimization_command_impl(
                    &recommendation,
                    dry_run,
                    &credential,
                    Some(&profile),
                    profile.privilege,
                    elevation_runner.as_ref(),
                    inspector.as_ref(),
                    &guard,
                    storage.as_deref(),
                    &cancel_bg,
                    None,
                    None,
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

    /// Performs a read-only check of whether a running Broomie daemon has active work that
    /// blocks a non-forced self-update (`force == false`), without shutting down the daemon.
    pub async fn check_daemon_busy_before_apply_update(&self) -> Result<(), BroomieError> {
        let endpoint = if let Some(ep) = &self.daemon_endpoint_override {
            ep.clone()
        } else if self.probe_daemon_on_update {
            match resolve_daemon_endpoint(&self.paths) {
                Ok(ep) => ep,
                Err(_) => return Ok(()),
            }
        } else {
            return Ok(());
        };
        check_daemon_busy_for_self_update(&endpoint).await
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
        if !force {
            self.check_daemon_busy_before_apply_update().await?;
        }
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let staging_root = self.paths.cache_dir.join("updates");
        let daemon_endpoint_override = self.daemon_endpoint_override.clone();
        let probe_daemon_on_update = self.probe_daemon_on_update;
        let signaler = self.signaler.clone();
        let inspector = self.inspector.clone();
        let rt_handle = tokio::runtime::Handle::current();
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
                let mut check = check_github_release_cached(
                    &paths,
                    &repo,
                    env!("CARGO_PKG_VERSION"),
                    &profile,
                    target_package,
                    false,
                )?;
                if !check.update_available && force {
                    check = check_github_release_cached(
                        &paths,
                        &repo,
                        env!("CARGO_PKG_VERSION"),
                        &profile,
                        target_package,
                        true,
                    )?;
                }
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
                run_self_update_with_pre_swap(
                    &SelfUpdateRequest {
                        info: &check,
                        target: &install_target,
                        package: target_package,
                        target_triple: triple,
                        staging_root: &staging_root,
                    },
                    &mut emit,
                    &cancel,
                    || {
                        let endpoint = if let Some(ep) = &daemon_endpoint_override {
                            Some(ep.clone())
                        } else if probe_daemon_on_update {
                            resolve_daemon_endpoint(&paths).ok()
                        } else {
                            None
                        };
                        if let Some(ep) = endpoint {
                            rt_handle.block_on(prepare_daemon_for_self_update(
                                &ep,
                                force,
                                Some(signaler.as_ref()),
                                Some(inspector.as_ref()),
                            ))?;
                        }
                        Ok(())
                    },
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
                let mut opts = broomie_platform::http::HttpRequestOptions::get(url);
                opts.headers = vec![("x-apikey".to_string(), api_key)];
                opts.timeout = Duration::from_secs(15);
                opts.connect_timeout = Some(Duration::from_secs(10));
                opts.max_redirects = 0;
                opts.https_only = true;
                opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
                opts.max_response_bytes = 2 * 1024 * 1024;

                let resp =
                    broomie_platform::http::execute(&opts, &cancel_bg).map_err(
                        |err| match err {
                            broomie_platform::http::HttpClientError::Cancelled => {
                                BroomieError::Cancelled
                            }
                            broomie_platform::http::HttpClientError::Io(io_err) => {
                                BroomieError::Io(io_err)
                            }
                            other => BroomieError::CommandFailed {
                                program: "http".to_string(),
                                reason: other.to_string(),
                            },
                        },
                    )?;
                if !(200..300).contains(&resp.status) {
                    return Err(BroomieError::CommandFailed {
                        program: "http".to_string(),
                        reason: format!("VirusTotal API returned HTTP {}", resp.status),
                    });
                }
                parse_virustotal_file_json(&normalized_sha, &resp.text_lossy())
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
            let (report, meta) = collect_outdated_packages_with_meta(
                &profile,
                &policy.included_managers,
                &policy.excluded_managers,
                &cancel_bg,
            );
            plan_universal_upgrade_with_meta(report, &meta, &policy, Utc::now())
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

    pub(super) async fn cmd_compact_wsl_vhdx(
        &self,
        prune_docker: bool,
        distros: Vec<String>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let paths = self.paths.clone();
        let profile = self.profile.clone();
        let elevation_runner = self.elevation_runner.clone();
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || {
            if matches!(profile.os, OsKind::Windows { .. })
                && profile.privilege != PrivilegeLevel::Administrator
                && profile.preferred_elevation().is_some()
            {
                let runner = ElevatedWslVhdxCompactRunner {
                    profile: profile.clone(),
                    elevation_runner,
                    cancel: cancel_bg.clone(),
                };
                let mut effective_profile = profile;
                effective_profile.privilege = PrivilegeLevel::Administrator;
                execute_wsl_vhdx_compaction_with_runner(
                    &paths,
                    &effective_profile,
                    prune_docker,
                    &distros,
                    None,
                    &runner,
                    &cancel_bg,
                )
            } else {
                let runner = OsWslVhdxCompactRunner;
                execute_wsl_vhdx_compaction_with_runner(
                    &paths,
                    &profile,
                    prune_docker,
                    &distros,
                    None,
                    &runner,
                    &cancel_bg,
                )
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("wsl vhdx compact join error: {e}")))??;

        if report.wsl_shutdown {
            self.invalidate_disk_scan_metrics();
        }
        Self::emit(&events, CoreEvent::WslVhdxCompacted(report)).await;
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

fn is_safe_linux_pkg_identifier(id: &str) -> bool {
    !id.is_empty() && !id.starts_with('-') && !id.contains(['\0', '\n', '\r', '/', '\\'])
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn encode_powershell_utf16le(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    encode_base64(&bytes)
}

struct ElevatedWslVhdxCompactRunner {
    profile: PlatformProfile,
    elevation_runner: Arc<dyn ElevationRunner>,
    cancel: CancellationToken,
}

impl WslVhdxCompactRunner for ElevatedWslVhdxCompactRunner {
    fn run_step(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<(i32, String, String), BroomieError> {
        if program.eq_ignore_ascii_case("docker") || program.eq_ignore_ascii_case("wsl") {
            return OsWslVhdxCompactRunner.run_step(program, args, env, timeout);
        }

        let effective_args_owned: Vec<String>;
        let effective_args: Vec<&str>;
        let desc: &str;

        if program.eq_ignore_ascii_case("powershell.exe") {
            desc = "Compact WSL2 / Docker .vhdx virtual disk via Optimize-VHD (Administrator)";
            if let Some((_, vhdx_val)) = env.iter().find(|(k, _)| *k == "BROOMIE_VHDX_PATH") {
                let vhdx_b64 = encode_base64(vhdx_val.as_bytes());
                let ps_cmd = format!(
                    "$p=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{vhdx_b64}'));Optimize-VHD -Path $p -Mode Full"
                );
                effective_args_owned = args
                    .iter()
                    .map(|a| {
                        if a.contains("$env:BROOMIE_VHDX_PATH") {
                            ps_cmd.clone()
                        } else {
                            (*a).to_string()
                        }
                    })
                    .collect();
                effective_args = effective_args_owned.iter().map(String::as_str).collect();
            } else {
                effective_args = args.to_vec();
            }
        } else if program.eq_ignore_ascii_case("diskpart.exe") {
            desc = "Compact WSL2 / Docker .vhdx virtual disk via diskpart (Administrator)";
            effective_args = args.to_vec();
        } else {
            return Err(BroomieError::Other(format!(
                "refusing unexpected WSL VHDX compaction step `{program}`"
            )));
        }

        let plan = ElevationPlan::for_command(&self.profile, program, &effective_args, desc)
            .ok_or_else(|| {
                BroomieError::Other(format!(
                    "no elevation tool available for WSL VHDX compaction step `{program}`"
                ))
            })?;
        let is_cancelled = || self.cancel.is_cancelled();
        let output = self.elevation_runner.execute_capturing_output(
            &plan,
            &ElevationCredential::NativePrompt,
            timeout,
            &is_cancelled,
        );
        match output.outcome {
            ElevationExecOutcome::Succeeded => Ok((0, output.stdout, String::new())),
            ElevationExecOutcome::AuthFailed(msg) => Err(BroomieError::ElevationAuthFailed(msg)),
            ElevationExecOutcome::Failed(msg) => {
                if self.cancel.is_cancelled() {
                    Err(BroomieError::Cancelled)
                } else {
                    Ok((1, output.stdout, msg))
                }
            }
        }
    }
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
            if !is_safe_linux_pkg_identifier(&app.identifier) {
                return None;
            }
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
            if !is_safe_linux_pkg_identifier(&app.identifier) {
                return None;
            }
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
            if !is_safe_linux_pkg_identifier(&app.identifier) {
                return None;
            }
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

fn build_elevation_plan_with_tool(
    tool: ElevationTool,
    supports_password_stdin: bool,
    target_program: &str,
    target_args: &[&str],
    description: impl Into<String>,
) -> Option<ElevationPlan> {
    let elevation_tools = match tool {
        ElevationTool::Pkexec => {
            if supports_password_stdin {
                vec![ElevationTool::Pkexec, ElevationTool::Sudo]
            } else {
                vec![ElevationTool::Pkexec]
            }
        }
        ElevationTool::Sudo => vec![ElevationTool::Sudo],
        ElevationTool::Osascript => {
            if supports_password_stdin {
                vec![ElevationTool::Osascript, ElevationTool::Sudo]
            } else {
                vec![ElevationTool::Osascript]
            }
        }
        ElevationTool::WindowsUac => vec![ElevationTool::WindowsUac],
    };
    let os = match tool {
        ElevationTool::Pkexec | ElevationTool::Sudo => {
            OsKind::Linux(broomie_platform::LinuxDistro::Other("linux".to_string()))
        }
        ElevationTool::Osascript => OsKind::MacOs {
            version: "15.0".to_string(),
        },
        ElevationTool::WindowsUac => OsKind::Windows {
            build: "26100".to_string(),
        },
    };
    let synthetic_profile = PlatformProfile {
        os,
        arch: String::new(),
        hostname: String::new(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools,
    };
    ElevationPlan::for_command(&synthetic_profile, target_program, target_args, description)
}

fn build_subcommand_elevation_plan(
    base_plan: &ElevationPlan,
    target_program: &str,
    target_args: &[&str],
    description: impl Into<String>,
) -> Option<ElevationPlan> {
    build_elevation_plan_with_tool(
        base_plan.tool,
        base_plan.supports_password_stdin,
        target_program,
        target_args,
        description,
    )
}

const MACOS_LSREGISTER_PATH: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptimizationRuleFamily {
    Standard,
    BtrfsManaged(BtrfsManagedRule),
    BtrfsDiscard,
    MacosSqliteVacuum,
}

#[derive(Debug, Clone)]
struct ValidatedOptimizationSpec {
    family: OptimizationRuleFamily,
    program: String,
    args: Vec<String>,
    allows_elevation: bool,
    requires_elevation_when_user: bool,
    description: String,
}

fn verify_btrfs_command_shape(
    rule_id: &str,
    program: &str,
    args: &[String],
    requires_elevation: Option<&ElevationPlan>,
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

    Ok(PathBuf::from(mp_str))
}

fn is_allowed_macos_sqlite_vacuum_target(rule_id: &str, db_path: &Path, home: &Path) -> bool {
    let raw = db_path.to_string_lossy();
    if raw.is_empty()
        || raw.contains(['\0', '\n', '\r'])
        || db_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let Ok(rel) = db_path.strip_prefix(home) else {
        return false;
    };
    let comps: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if comps.len() != rel.components().count() {
        return false;
    }
    let suffix = rule_id.split_once(':').map(|(_, s)| s);
    match comps.as_slice() {
        [lib, dir, file] if lib == "Library" && dir == "Safari" && file == "History.db" => {
            matches!(suffix, None | Some("safari_history"))
        }
        [lib, dir, file] if lib == "Library" && dir == "Messages" && file == "chat.db" => {
            matches!(suffix, None | Some("messages_database"))
        }
        [lib, mail, ver, mail_data, file]
            if lib == "Library"
                && mail == "Mail"
                && ver.starts_with('V')
                && mail_data == "MailData"
                && file == "Envelope Index" =>
        {
            let ver_slug: String = ver
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            let expected = format!("apple_mail_envelope_index_{ver_slug}");
            suffix.is_none() || suffix == Some(expected.as_str())
        }
        _ => false,
    }
}

fn verify_elevation_plan_matches_spec(
    rule_id: &str,
    plan: &ElevationPlan,
    expected_program: &str,
    expected_args: &[String],
) -> Result<(), String> {
    let Some((target_prog, target_args)) = plan.target_command() else {
        return Err(format!(
            "Safety guard rejected elevation plan missing target command for rule `{rule_id}`."
        ));
    };
    if target_prog != expected_program || target_args != expected_args {
        return Err(format!(
            "Safety guard rejected mismatched elevation plan target `{target_prog} {}` for rule `{rule_id}`; expected `{expected_program} {}`.",
            target_args.join(" "),
            expected_args.join(" "),
        ));
    }
    if matches!(plan.tool, ElevationTool::Sudo | ElevationTool::Pkexec)
        && (plan.args.first().map(String::as_str) != Some(expected_program)
            || plan.args.get(1..) != Some(expected_args))
    {
        return Err(format!(
            "Safety guard rejected mismatched outer elevation arguments for rule `{rule_id}`."
        ));
    }
    Ok(())
}

fn validate_optimization_command_registry(
    recommendation: &OptimizationRecommendation,
    guard: &SafetyGuard,
    privilege: PrivilegeLevel,
    profile_opt: Option<&PlatformProfile>,
) -> Result<ValidatedOptimizationSpec, String> {
    let OptimizationAction::Command {
        program,
        args,
        requires_elevation,
    } = &recommendation.action
    else {
        return Err("Optimization recommendation is not an actionable Command".to_string());
    };

    if program.is_empty() || program.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return Err("invalid optimization command or NUL byte in argument".to_string());
    }

    let id = recommendation.id.as_str();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    let spec = if let Some(btrfs_kind) = classify_btrfs_managed_rule(id) {
        let mp = verify_btrfs_command_shape(id, program, args, requires_elevation.as_ref())?;
        let mp_display = mp.display();
        let description = match btrfs_kind {
            BtrfsManagedRule::MetadataBalance => {
                format!("Run safe light Btrfs metadata balance (-musage=50) on {mp_display}")
            }
            BtrfsManagedRule::HealthBalance => {
                format!("Balance fragmented Btrfs filesystem on {mp_display}")
            }
            BtrfsManagedRule::ResizeMax => {
                format!("Expand Btrfs filesystem on {mp_display} to fill backing device")
            }
        };
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::BtrfsManaged(btrfs_kind),
            program: program.clone(),
            args: args.clone(),
            allows_elevation: true,
            requires_elevation_when_user: true,
            description,
        }
    } else if rule_id_matches(id, "opt.storage.btrfs_discard") {
        let Some(mp) = (match arg_refs.as_slice() {
            ["-o", "remount,discard=async", mp] if program == "mount" => Some(*mp),
            _ => None,
        }) else {
            return Err(format!(
                "Safety guard rejected invalid command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        };
        if !is_safe_mount_arg(mp) {
            return Err(format!(
                "Safety guard rejected invalid command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }
        if let Some((_, suffix)) = id.split_once(':')
            && mp != suffix
        {
            return Err(format!(
                "Safety guard rejected Btrfs discard mount `{mp}` not matching rule suffix `{suffix}`."
            ));
        }
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::BtrfsDiscard,
            program: "mount".to_string(),
            args: vec![
                "-o".to_string(),
                "remount,discard=async".to_string(),
                mp.to_string(),
            ],
            allows_elevation: true,
            requires_elevation_when_user: true,
            description: format!("Remount {mp} with Btrfs discard=async"),
        }
    } else if rule_id_matches(id, "opt.macos.sqlite_vacuum") {
        if program != "sqlite3" || arg_refs.len() != 2 || arg_refs[1] != "VACUUM;" {
            return Err(format!(
                "Safety guard rejected invalid SQLite vacuum command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }
        let db_path = Path::new(arg_refs[0]);
        if !is_allowed_macos_sqlite_vacuum_target(id, db_path, &guard.paths().home) {
            return Err(format!(
                "Safety guard rejected non-allowlisted SQLite database `{}` for rule `{id}`.",
                db_path.display()
            ));
        }
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::MacosSqliteVacuum,
            program: "sqlite3".to_string(),
            args: vec![arg_refs[0].to_string(), "VACUUM;".to_string()],
            allows_elevation: false,
            requires_elevation_when_user: false,
            description: format!("Compact SQLite database {}", db_path.display()),
        }
    } else if let Some(vm_name) = id.strip_prefix("opt.storage.colima_fstrim.") {
        if !is_valid_vm_instance_name(vm_name)
            || program != "colima"
            || arg_refs.as_slice() != ["ssh", "--profile", vm_name, "--", "sudo", "fstrim", "-av"]
        {
            return Err(format!(
                "Safety guard rejected invalid Colima fstrim command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::Standard,
            program: "colima".to_string(),
            args: args.clone(),
            allows_elevation: false,
            requires_elevation_when_user: false,
            description: format!("Run fstrim inside Colima profile {vm_name}"),
        }
    } else if let Some(vm_name) = id.strip_prefix("opt.storage.lima_fstrim.") {
        if !is_valid_vm_instance_name(vm_name)
            || program != "limactl"
            || arg_refs.as_slice() != ["shell", vm_name, "--", "sudo", "fstrim", "-av"]
        {
            return Err(format!(
                "Safety guard rejected invalid Lima fstrim command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::Standard,
            program: "limactl".to_string(),
            args: args.clone(),
            allows_elevation: false,
            requires_elevation_when_user: false,
            description: format!("Run fstrim inside Lima instance {vm_name}"),
        }
    } else {
        let (exp_prog, exp_args, allows_elev, req_elev_user, desc): (
            &str,
            &[&str],
            bool,
            bool,
            &str,
        ) = match id {
            "opt.storage.fstrim_timer" => (
                "systemctl",
                &["enable", "--now", "fstrim.timer"],
                true,
                true,
                "Enable and start weekly fstrim.timer",
            ),
            "opt.storage.fstrim_now" => (
                "fstrim",
                &["-av"],
                true,
                true,
                "Run fstrim -av to reclaim unused storage blocks",
            ),
            "opt.system.journald_cap" => (
                "journalctl",
                &["--vacuum-size=500M"],
                true,
                true,
                "Vacuum systemd journal logs to 500 MiB",
            ),
            "opt.system.paccache_keep1" => (
                "paccache",
                &["-rk1"],
                true,
                true,
                "Clean pacman package cache keeping 1 version (-rk1)",
            ),
            "opt.system.paccache_uninstalled" => (
                "paccache",
                &["-ruk0"],
                true,
                true,
                "Remove uninstalled packages from pacman cache (-ruk0)",
            ),
            "opt.linux.dns_flush" => (
                "resolvectl",
                &["flush-caches"],
                false,
                false,
                "Flush systemd-resolved DNS cache",
            ),
            "opt.macos.dsstore_network" => (
                "defaults",
                &[
                    "write",
                    "com.apple.desktopservices",
                    "DSDontWriteNetworkStores",
                    "-bool",
                    "true",
                ],
                false,
                false,
                "Disable .DS_Store files on network volumes",
            ),
            "opt.macos.quicklook_cache" => (
                "qlmanage",
                &["-r", "cache"],
                false,
                false,
                "Reset macOS QuickLook cache",
            ),
            "macos.launchservices_rebuild" => (
                MACOS_LSREGISTER_PATH,
                &["-gc", "-r", "-all", "local,system,user"],
                false,
                false,
                "Rebuild macOS LaunchServices database",
            ),
            "macos.quicklook_reset" => (
                "sh",
                &["-c", "qlmanage -r && qlmanage -r cache"],
                false,
                false,
                "Reset macOS QuickLook server and cache",
            ),
            "macos.font_cache_reset" => (
                "atsutil",
                &["databases", "-removeUser"],
                false,
                false,
                "Reset macOS user font cache",
            ),
            "opt.macos.dns_flush" => (
                "sh",
                &[
                    "-c",
                    "dscacheutil -flushcache && killall -HUP mDNSResponder",
                ],
                true,
                true,
                "Flush macOS DNS cache and signal mDNSResponder",
            ),
            "opt.windows.trim_disabled" => (
                "fsutil",
                &["behavior", "set", "DisableDeleteNotify", "0"],
                true,
                true,
                "Enable Windows TRIM (DisableDeleteNotify = 0)",
            ),
            "win.winsxs_cleanup" => (
                "dism.exe",
                &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                true,
                true,
                "Run DISM StartComponentCleanup to reclaim WinSxS space",
            ),
            "opt.windows.dns_flush" => (
                "ipconfig",
                &["/flushdns"],
                false,
                false,
                "Flush Windows DNS resolver cache",
            ),
            _ => {
                return Err(format!(
                    "Safety guard rejected unknown or non-allowlisted optimization rule `{id}`."
                ));
            }
        };

        if program != exp_prog || arg_refs.as_slice() != exp_args {
            return Err(format!(
                "Safety guard rejected non-allowlisted command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }

        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::Standard,
            program: exp_prog.to_string(),
            args: exp_args.iter().map(|s| (*s).to_string()).collect(),
            allows_elevation: allows_elev,
            requires_elevation_when_user: req_elev_user,
            description: desc.to_string(),
        }
    };

    match requires_elevation {
        Some(caller_plan) => {
            if !spec.allows_elevation {
                return Err(format!(
                    "Safety guard rejected unexpected privilege elevation plan for unprivileged rule `{id}`."
                ));
            }
            verify_elevation_plan_matches_spec(id, caller_plan, &spec.program, &spec.args)?;
            if let Some(profile) = profile_opt {
                if profile.preferred_elevation().is_none() {
                    return Err(format!(
                        "No supported elevation tool available on host for rule `{id}`."
                    ));
                }
                if !profile.elevation_tools.contains(&caller_plan.tool) {
                    return Err(format!(
                        "Safety guard rejected unsupported elevation tool {:?} for rule `{id}`.",
                        caller_plan.tool
                    ));
                }
            }
        }
        None => {
            if spec.requires_elevation_when_user && privilege == PrivilegeLevel::User {
                return Err(format!(
                    "Safety guard rejected unprivileged execution of elevation-required rule `{id}`."
                ));
            }
        }
    }

    Ok(spec)
}

/// Validates an [`OptimizationRecommendation`] command payload against the server-side registry.
#[allow(dead_code)]
pub(crate) fn validate_server_optimization_recommendation(
    recommendation: &OptimizationRecommendation,
    guard: &SafetyGuard,
    privilege: PrivilegeLevel,
) -> Result<(), String> {
    if matches!(recommendation.action, OptimizationAction::Advisory { .. }) {
        return Ok(());
    }
    validate_optimization_command_registry(recommendation, guard, privilege, None).map(|_| ())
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
    let mount_path = verify_btrfs_command_shape(rule_id, program, args, requires_elevation)?;
    if !writable_btrfs_mounts.iter().any(|m| m == &mount_path) {
        return Err(format!(
            "Safety guard rejected `{}`: target is not a live mounted writable Btrfs filesystem.",
            mount_path.display()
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
        let Some(status_plan) = build_subcommand_elevation_plan(
            base_plan,
            "btrfs",
            &["balance", "status", &mp_str],
            format!("Pre-flight check `btrfs balance status {mp_str}`"),
        ) else {
            return Err(BtrfsPreflightError::Fatal(BroomieError::Other(
                "could not build elevation plan for `btrfs balance status`".to_string(),
            )));
        };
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
        )?;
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
    let trim_plan = if let Some(base) = requires_elevation {
        let Some(plan) = build_subcommand_elevation_plan(
            base,
            "fstrim",
            &["-v", &mp_str],
            format!("Trim freed space on {mp_str} after Btrfs resize"),
        ) else {
            let detail = format!(
                "{step1_detail}; post-resize `{trim_cmd_display}` failed: could not build elevation plan"
            );
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &format!("{cmd_display}; {trim_cmd_display}"),
                recommendation.risk,
                "Attention",
                Some("could not build elevation plan for post-resize fstrim".to_string()),
            )?;
            return Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Attention,
                detail,
                dry_run: false,
            });
        };
        Some(plan)
    } else {
        None
    };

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

#[cfg(test)]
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
    execute_optimization_command_impl(
        recommendation,
        dry_run,
        credential,
        None,
        privilege,
        elevation_runner,
        inspector,
        guard,
        storage,
        cancel,
        writable_btrfs_mounts_override,
        resize_post_trim_override,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_optimization_command_impl(
    recommendation: &OptimizationRecommendation,
    dry_run: bool,
    credential: &ElevationCredential,
    profile_opt: Option<&PlatformProfile>,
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
    let spec =
        match validate_optimization_command_registry(recommendation, guard, privilege, profile_opt)
        {
            Ok(spec) => spec,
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
                    dry_run,
                });
            }
        };

    // Reconstruct the ElevationPlan strictly server-side from validated registry program + args;
    // never execute a caller-supplied ElevationPlan directly (CORE-05).
    let reconstructed_plan: Option<ElevationPlan> = if spec.allows_elevation
        && privilege == PrivilegeLevel::User
    {
        if let Some(caller_plan) = requires_elevation.as_ref() {
            let arg_refs: Vec<&str> = spec.args.iter().map(String::as_str).collect();
            let plan = match profile_opt {
                Some(profile) => {
                    ElevationPlan::for_command(profile, &spec.program, &arg_refs, &spec.description)
                }
                None => build_elevation_plan_with_tool(
                    caller_plan.tool,
                    caller_plan.supports_password_stdin,
                    &spec.program,
                    &arg_refs,
                    &spec.description,
                ),
            };
            if plan.is_none() {
                let msg = format!(
                    "Could not reconstruct server-side elevation plan for rule `{}`.",
                    recommendation.id
                );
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
                    dry_run,
                });
            }
            plan
        } else {
            None
        }
    } else {
        None
    };

    let btrfs_rule = match spec.family {
        OptimizationRuleFamily::BtrfsManaged(kind) => Some(kind),
        _ => None,
    };
    let validated_cmd_display = format_optimization_command(&spec.program, &spec.args);

    if dry_run {
        let detail = if matches!(
            recommendation.id.as_str(),
            "opt.system.paccache_keep1" | "opt.system.paccache_uninstalled"
        ) && spec.program == "paccache"
        {
            let uninstalled_only = recommendation.id == "opt.system.paccache_uninstalled";
            if let Some(preview) = probe_paccache_dry_run_preview(uninstalled_only) {
                format!(
                    "Dry-run (`{validated_cmd_display}`): {} candidate package(s), {} reclaimable",
                    preview.candidate_count, preview.size_display
                )
            } else {
                format!("Dry-run: would execute `{validated_cmd_display}`")
            }
        } else if btrfs_rule == Some(BtrfsManagedRule::ResizeMax)
            && let Some(mp_arg) = spec.args.get(3)
        {
            let discard_supported = resize_post_trim_override.unwrap_or_else(|| {
                btrfs_mount_supports_discard(Path::new(mp_arg))
                    && broomie_platform::find_executable_in_enriched_path("fstrim").is_some()
            });
            if discard_supported {
                format!(
                    "Dry-run: would execute `{validated_cmd_display}` followed by discrete `fstrim -v {mp_arg}`"
                )
            } else {
                format!(
                    "Dry-run: would execute `{validated_cmd_display}` (post-resize `fstrim` skipped: backing device discard unsupported)"
                )
            }
        } else {
            format!("Dry-run: would execute `{validated_cmd_display}`")
        };
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &validated_cmd_display,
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
            &spec.program,
            &spec.args,
            reconstructed_plan.as_ref(),
            btrfs_mounts,
        ) {
            Ok(mp) => mp,
            Err(reason) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &validated_cmd_display,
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
            &validated_cmd_display,
            privilege,
            credential,
            reconstructed_plan.as_ref(),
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
                    &validated_cmd_display,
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
    } else if spec.family == OptimizationRuleFamily::BtrfsDiscard
        && let Some(mp_arg) = spec.args.get(2)
    {
        let live_mounts;
        let btrfs_mounts: &[PathBuf] = match writable_btrfs_mounts_override {
            Some(m) => m,
            None => {
                live_mounts = live_writable_btrfs_mounts();
                &live_mounts
            }
        };
        let mount_path = Path::new(mp_arg);
        if !btrfs_mounts.iter().any(|m| m == mount_path) {
            let reason = format!(
                "Safety guard rejected `{mp_arg}`: target is not a live mounted writable Btrfs filesystem."
            );
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &validated_cmd_display,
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
    }

    if spec.family == OptimizationRuleFamily::MacosSqliteVacuum
        && let Some(db_arg) = spec.args.first()
        && let Err(reason) = verify_sqlite_vacuum_safe_at_apply(Path::new(db_arg), inspector, guard)
    {
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &validated_cmd_display,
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

    if reconstructed_plan.is_some() && privilege == PrivilegeLevel::User && !credential_validated {
        validate_elevation_credential(
            recommendation,
            &validated_cmd_display,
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
            &validated_cmd_display,
            &spec.program,
            &spec.args,
            reconstructed_plan.as_ref(),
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

    if let Some(ref plan) = reconstructed_plan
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
                    &validated_cmd_display,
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
                        &validated_cmd_display,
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
                    &validated_cmd_display,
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
                        reconstructed_plan.as_ref(),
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
                        &validated_cmd_display,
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
                    &validated_cmd_display,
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

    match run_bounded_cli_command(&spec.program, &spec.args, cli_timeout, None, cancel) {
        Ok(stdout) => {
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &validated_cmd_display,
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
                    &validated_cmd_display,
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
                &validated_cmd_display,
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

const READ_ONLY_HELPER_OR_MUTATION_ERR: &str =
    "read-only backend cannot access broomie-helper or mutate state";

fn vault_record_to_item_local(rec: &VaultEntryRecord) -> VaultSnapshotItem {
    VaultSnapshotItem {
        id: rec.id.clone(),
        original_path: PathBuf::from(&rec.original_path),
        vault_path: PathBuf::from(&rec.vault_path),
        size_bytes: rec.size_bytes,
        content_hash: rec.blake3_hex.clone(),
        created_at: rec.created_at,
        expires_at: rec.expires_at,
        watched_root: PathBuf::from(&rec.watched_root),
        used_cow_clone: rec.used_cow_clone,
    }
}

fn vault_item_to_record_local(item: &VaultSnapshotItem) -> VaultEntryRecord {
    VaultEntryRecord {
        id: item.id.clone(),
        original_path: item.original_path.to_string_lossy().into_owned(),
        vault_path: item.vault_path.to_string_lossy().into_owned(),
        size_bytes: item.size_bytes,
        blake3_hex: item.content_hash.clone(),
        created_at: item.created_at,
        expires_at: item.expires_at,
        watched_root: item.watched_root.to_string_lossy().into_owned(),
        used_cow_clone: item.used_cow_clone,
    }
}

const TRUSTED_UNIX_HELPER_INSTALL_PATH: &str = "/usr/local/libexec/broomie-helper";
const MACOS_BUNDLE_HELPER_REL_SUBPATH: &str = "Library/LaunchServices/dev.broomie.helper";

fn is_non_symlink_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn resolve_helper_binary_path_from(
    startup_exe: &Path,
    current_exe: Option<&Path>,
    program_files: Option<&OsStr>,
    os: &OsKind,
) -> Option<PathBuf> {
    let exe_name = if matches!(os, OsKind::Windows { .. }) {
        "broomie-helper.exe"
    } else {
        "broomie-helper"
    };

    for exe in std::iter::once(startup_exe).chain(current_exe) {
        if let Some(parent) = exe.parent()
            && !parent.as_os_str().is_empty()
        {
            if matches!(os, OsKind::MacOs { .. })
                && let Some(contents_dir) = parent.parent()
            {
                let bundle_helper = contents_dir.join(MACOS_BUNDLE_HELPER_REL_SUBPATH);
                if is_non_symlink_regular_file(&bundle_helper) {
                    return Some(bundle_helper);
                }
            }
            let sibling = parent.join(exe_name);
            if is_non_symlink_regular_file(&sibling) {
                return Some(sibling);
            }
        }
    }

    match os {
        OsKind::Linux(_) => {
            for candidate in [
                Path::new("/usr/local/libexec/broomie-helper"),
                Path::new("/usr/libexec/broomie-helper"),
            ] {
                if is_non_symlink_regular_file(candidate) {
                    return Some(candidate.to_path_buf());
                }
            }
        }
        OsKind::MacOs { .. } => {
            for candidate in [
                Path::new("/usr/local/libexec/broomie-helper"),
                Path::new("/usr/libexec/broomie-helper"),
                Path::new(
                    "/Applications/Broomie.app/Contents/Library/LaunchServices/dev.broomie.helper",
                ),
            ] {
                if is_non_symlink_regular_file(candidate) {
                    return Some(candidate.to_path_buf());
                }
            }
        }
        OsKind::Windows { .. } => {
            if let Some(pf) = program_files
                && !pf.is_empty()
            {
                let pf_path = Path::new(pf);
                if pf_path.is_absolute() {
                    let candidate = pf_path.join("Broomie").join("broomie-helper.exe");
                    if is_non_symlink_regular_file(&candidate) {
                        return Some(candidate);
                    }
                }
            }
            #[cfg(windows)]
            {
                let fallback = Path::new(r"C:\Program Files\Broomie\broomie-helper.exe");
                if is_non_symlink_regular_file(fallback) {
                    return Some(fallback.to_path_buf());
                }
            }
        }
    }

    None
}

fn resolve_helper_binary_path_for_os(os: &OsKind) -> Option<PathBuf> {
    let startup = crate::daemon::startup_exe();
    let current = std::env::current_exe().ok();
    let program_files = std::env::var_os("ProgramFiles");
    resolve_helper_binary_path_from(&startup, current.as_deref(), program_files.as_deref(), os)
}

#[cfg(unix)]
fn verify_unix_dir_trust(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = std::fs::symlink_metadata(dir)
        .map_err(|err| format!("failed to stat directory {}: {err}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked system directory {}",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("path {} is not a directory", dir.display()));
    }
    if meta.uid() != 0 {
        return Err(format!(
            "directory {} must be owned by root (uid=0, found uid={})",
            dir.display(),
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o022) != 0 {
        return Err(format!(
            "directory {} has insecure group/world write permissions ({mode:#o})",
            dir.display()
        ));
    }
    Ok(())
}

fn is_unix_or_native_absolute(path: &Path) -> bool {
    path.is_absolute() || path.to_str().is_some_and(|s| s.starts_with('/'))
}

fn verify_unix_existing_ancestors_trusted(path: &Path) -> Result<(), String> {
    if !is_unix_or_native_absolute(path)
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "privileged Unix path must be absolute without '..': {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("refusing symlinked target {}", path.display()));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("failed to stat {}: {err}", path.display()));
            }
        }
        for ancestor in path.ancestors().skip(1) {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            match std::fs::symlink_metadata(ancestor) {
                Ok(_) => verify_unix_dir_trust(ancestor)?,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(format!(
                        "failed to stat ancestor {}: {err}",
                        ancestor.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn verify_unix_trusted_binary_and_parents(path: &Path) -> Result<(), String> {
    if !is_unix_or_native_absolute(path)
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "helper binary path must be absolute without '..': {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let meta = std::fs::symlink_metadata(path)
            .map_err(|err| format!("failed to stat helper binary {}: {err}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked helper binary {}",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "helper binary {} is not a regular file",
                path.display()
            ));
        }
        if meta.uid() != 0 {
            return Err(format!(
                "helper binary {} must be root-owned (uid=0, found uid={})",
                path.display(),
                meta.uid()
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o022) != 0 {
            return Err(format!(
                "helper binary {} must not be group- or world-writable ({mode:#o})",
                path.display()
            ));
        }
        for ancestor in path.ancestors().skip(1) {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            verify_unix_dir_trust(ancestor)?;
        }
    }
    Ok(())
}

fn default_trusted_helper_install_path(os: &OsKind) -> PathBuf {
    match os {
        OsKind::Windows { .. } => {
            if let Some(pf) = std::env::var_os("ProgramFiles")
                && !pf.is_empty()
                && Path::new(&pf).is_absolute()
            {
                return PathBuf::from(pf).join("Broomie").join("broomie-helper.exe");
            }
            PathBuf::from(r"C:\Program Files\Broomie\broomie-helper.exe")
        }
        OsKind::Linux(_) | OsKind::MacOs { .. } => PathBuf::from(TRUSTED_UNIX_HELPER_INSTALL_PATH),
    }
}

fn is_trusted_system_unix_helper_location(path: &Path) -> bool {
    path.starts_with("/usr/local/libexec")
        || path.starts_with("/usr/libexec")
        || path.starts_with("/usr/bin")
        || path.starts_with("/usr/local/bin")
}

fn resolve_helper_install_target(
    profile: &PlatformProfile,
    resolved_bin: Option<&Path>,
) -> PathBuf {
    let default_target = default_trusted_helper_install_path(&profile.os);
    let Some(candidate) = resolved_bin else {
        return default_target;
    };
    match profile.os {
        OsKind::Linux(_) | OsKind::MacOs { .. } => {
            if is_trusted_system_unix_helper_location(candidate)
                && verify_unix_trusted_binary_and_parents(candidate).is_ok()
            {
                candidate.to_path_buf()
            } else {
                default_target
            }
        }
        OsKind::Windows { .. } => {
            if let Some(default_dir) = default_target.parent()
                && candidate.starts_with(default_dir)
            {
                candidate.to_path_buf()
            } else {
                default_target
            }
        }
    }
}

fn build_windows_helper_install_ps_script(
    src_bin: &Path,
    dst_bin: &Path,
    win_plan: &WindowsHelperServicePlan,
) -> Result<String, BroomieError> {
    let src_str = src_bin.to_string_lossy();
    let dst_str = dst_bin.to_string_lossy();
    if src_str.contains(['\0', '\r', '\n']) || dst_str.contains(['\0', '\r', '\n']) {
        return Err(BroomieError::Other(
            "invalid NUL or newline in helper binary path".to_string(),
        ));
    }
    for arg in win_plan
        .sc_create_args
        .iter()
        .chain(win_plan.sc_privs_args.iter())
    {
        if arg.contains(['\0', '\r', '\n']) {
            return Err(BroomieError::Other(
                "invalid NUL or newline in Windows helper service argument".to_string(),
            ));
        }
    }

    let ps_b64_expr = |raw: &str| {
        let b64 = encode_base64(raw.as_bytes());
        format!("[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))")
    };

    let dst_expr = ps_b64_expr(&dst_str);
    let copy_block = if src_bin != dst_bin {
        let src_expr = ps_b64_expr(&src_str);
        format!(
            "$src={src_expr};$dstDir=Split-Path -Parent $dst;if(-not (Test-Path -LiteralPath $dstDir)){{New-Item -ItemType Directory -Path $dstDir -Force|Out-Null}};Copy-Item -LiteralPath $src -Destination $dst -Force;"
        )
    } else {
        String::new()
    };

    let create_exprs: Vec<String> = win_plan
        .sc_create_args
        .iter()
        .map(|a| ps_b64_expr(a))
        .collect();
    let privs_exprs: Vec<String> = win_plan
        .sc_privs_args
        .iter()
        .map(|a| ps_b64_expr(a))
        .collect();

    Ok(format!(
        "$ErrorActionPreference='Stop';if(Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue){{$PSNativeCommandUseErrorActionPreference=$false}};$dst={dst_expr};& sc.exe stop {WINDOWS_HELPER_SERVICE_NAME}|Out-Null;& sc.exe delete {WINDOWS_HELPER_SERVICE_NAME}|Out-Null;Start-Sleep -Milliseconds 300;{copy_block}$createArgs=@({create_joined});& sc.exe @createArgs;if($LASTEXITCODE -ne 0){{exit $LASTEXITCODE}};$privsArgs=@({privs_joined});& sc.exe @privsArgs;if($LASTEXITCODE -ne 0){{exit $LASTEXITCODE}};& sc.exe start {WINDOWS_HELPER_SERVICE_NAME};if($LASTEXITCODE -ne 0){{exit $LASTEXITCODE}}",
        create_joined = create_exprs.join(","),
        privs_joined = privs_exprs.join(","),
    ))
}

fn build_windows_helper_uninstall_ps_script() -> String {
    format!(
        "$ErrorActionPreference='Stop';if(Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue){{$PSNativeCommandUseErrorActionPreference=$false}};& sc.exe stop {WINDOWS_HELPER_SERVICE_NAME}|Out-Null;if($LASTEXITCODE -eq 0){{Start-Sleep -Milliseconds 300}};& sc.exe delete {WINDOWS_HELPER_SERVICE_NAME};if($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060){{exit $LASTEXITCODE}};exit 0"
    )
}

fn build_helper_uninstall_plan(profile: &PlatformProfile) -> Option<ElevationPlan> {
    match profile.os {
        OsKind::Linux { .. } => {
            let unit_path = format!("/etc/systemd/system/{SYSTEMD_HELPER_UNIT_NAME}");
            let script = format!(
                "systemctl disable --now {SYSTEMD_HELPER_UNIT_NAME} >/dev/null 2>&1 || true; rm -f {} && systemctl daemon-reload",
                shell_single_quote(&unit_path),
            );
            ElevationPlan::for_command(
                profile,
                "sh",
                &["-c", &script],
                "Disable and remove broomie-helper systemd service",
            )
        }
        OsKind::MacOs { .. } => {
            let plist_path = format!("/Library/LaunchDaemons/{MACOS_HELPER_LABEL}.plist");
            let script = format!(
                "launchctl bootout system/{MACOS_HELPER_LABEL} >/dev/null 2>&1 || true; rm -f {}",
                shell_single_quote(&plist_path),
            );
            ElevationPlan::for_command(
                profile,
                "sh",
                &["-c", &script],
                "Unload and remove broomie-helper LaunchDaemon",
            )
        }
        OsKind::Windows { .. } => {
            let ps_script = build_windows_helper_uninstall_ps_script();
            let encoded = encode_powershell_utf16le(&ps_script);
            ElevationPlan::for_command(
                profile,
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded],
                "Stop and remove BroomieHelper Windows Service",
            )
        }
    }
}

fn build_helper_install_plan(
    profile: &PlatformProfile,
    src_bin: &Path,
    target_bin: &Path,
    rendered_template: &str,
    win_plan: Option<&WindowsHelperServicePlan>,
) -> Result<ElevationPlan, BroomieError> {
    if rendered_template.contains('\0') {
        return Err(BroomieError::Other(
            "helper service template contains NUL byte".to_string(),
        ));
    }
    let src_str = src_bin.to_string_lossy();
    let target_str = target_bin.to_string_lossy();
    if src_str.contains(['\0', '\n', '\r']) || target_str.contains(['\0', '\n', '\r']) {
        return Err(BroomieError::Other(
            "helper binary path contains forbidden control character".to_string(),
        ));
    }

    match profile.os {
        OsKind::Linux { .. } => {
            if src_bin == target_bin {
                verify_unix_trusted_binary_and_parents(src_bin).map_err(BroomieError::Other)?;
            } else {
                if !is_non_symlink_regular_file(src_bin) {
                    return Err(BroomieError::Other(format!(
                        "refusing non-regular or symlinked helper source {}",
                        src_bin.display()
                    )));
                }
                verify_unix_existing_ancestors_trusted(target_bin).map_err(BroomieError::Other)?;
            }

            let unit_dst = format!("/etc/systemd/system/{SYSTEMD_HELPER_UNIT_NAME}");
            #[cfg(target_os = "linux")]
            verify_unix_existing_ancestors_trusted(Path::new(&unit_dst))
                .map_err(BroomieError::Other)?;

            let target_dir = target_bin
                .parent()
                .ok_or_else(|| BroomieError::Other("helper target missing parent dir".into()))?;
            let q_target_dir = shell_single_quote(&target_dir.to_string_lossy());
            let q_src = shell_single_quote(&src_str);
            let q_target = shell_single_quote(&target_str);
            let q_unit_dst = shell_single_quote(&unit_dst);
            let q_unit_content = shell_single_quote(rendered_template);

            let copy_step = if src_bin != target_bin {
                format!(
                    "install -d -o root -g root -m 0755 {q_target_dir} && install -o root -g root -m 0755 {q_src} {q_target} && "
                )
            } else {
                String::new()
            };
            let script = format!(
                "{copy_step}[ ! -L {q_target} ] && [ -f {q_target} ] && install -d -o root -g root -m 0755 /etc/systemd/system && tmp_unit=$(mktemp /etc/systemd/system/.broomie-helper.service.XXXXXX) && trap 'rm -f \"$tmp_unit\"' EXIT && printf '%s' {q_unit_content} > \"$tmp_unit\" && chown root:root \"$tmp_unit\" && chmod 0644 \"$tmp_unit\" && mv -f \"$tmp_unit\" {q_unit_dst} && trap - EXIT && systemctl daemon-reload && systemctl enable --now {SYSTEMD_HELPER_UNIT_NAME}"
            );
            ElevationPlan::for_command(
                profile,
                "sh",
                &["-c", &script],
                "Install and start broomie-helper systemd service",
            )
            .ok_or_else(|| {
                BroomieError::Other(
                    "no elevation tool available to install broomie-helper".to_string(),
                )
            })
        }
        OsKind::MacOs { .. } => {
            if src_bin == target_bin {
                verify_unix_trusted_binary_and_parents(src_bin).map_err(BroomieError::Other)?;
            } else {
                if !is_non_symlink_regular_file(src_bin) {
                    return Err(BroomieError::Other(format!(
                        "refusing non-regular or symlinked helper source {}",
                        src_bin.display()
                    )));
                }
                verify_unix_existing_ancestors_trusted(target_bin).map_err(BroomieError::Other)?;
            }

            let plist_dst = format!("/Library/LaunchDaemons/{MACOS_HELPER_LABEL}.plist");
            #[cfg(target_os = "macos")]
            verify_unix_existing_ancestors_trusted(Path::new(&plist_dst))
                .map_err(BroomieError::Other)?;

            let target_dir = target_bin
                .parent()
                .ok_or_else(|| BroomieError::Other("helper target missing parent dir".into()))?;
            let q_target_dir = shell_single_quote(&target_dir.to_string_lossy());
            let q_src = shell_single_quote(&src_str);
            let q_target = shell_single_quote(&target_str);
            let q_plist_dst = shell_single_quote(&plist_dst);
            let q_plist_content = shell_single_quote(rendered_template);

            let copy_step = if src_bin != target_bin {
                format!(
                    "install -d -o root -g wheel -m 0755 {q_target_dir} && install -o root -g wheel -m 0755 {q_src} {q_target} && "
                )
            } else {
                String::new()
            };
            let script = format!(
                "{copy_step}[ ! -L {q_target} ] && [ -f {q_target} ] && install -d -o root -g wheel -m 0755 /Library/LaunchDaemons && tmp_plist=$(mktemp /Library/LaunchDaemons/.{MACOS_HELPER_LABEL}.plist.XXXXXX) && trap 'rm -f \"$tmp_plist\"' EXIT && printf '%s' {q_plist_content} > \"$tmp_plist\" && chown root:wheel \"$tmp_plist\" && chmod 0644 \"$tmp_plist\" && mv -f \"$tmp_plist\" {q_plist_dst} && trap - EXIT && {{ launchctl bootout system/{MACOS_HELPER_LABEL} >/dev/null 2>&1 || true; }} && launchctl bootstrap system {q_plist_dst} && launchctl kickstart -k system/{MACOS_HELPER_LABEL}"
            );
            ElevationPlan::for_command(
                profile,
                "sh",
                &["-c", &script],
                "Install and load broomie-helper LaunchDaemon",
            )
            .ok_or_else(|| {
                BroomieError::Other(
                    "no elevation tool available to install broomie-helper".to_string(),
                )
            })
        }
        OsKind::Windows { .. } => {
            let owned_plan;
            let plan_ref = match win_plan {
                Some(p) => p,
                None => {
                    #[cfg(windows)]
                    let sid = resolve_windows_current_user_sid();
                    #[cfg(not(windows))]
                    let sid = "S-1-5-32-544".to_string();
                    owned_plan = render_windows_service_install_plan(target_bin, &sid)
                        .map_err(|e| BroomieError::Other(e.to_string()))?;
                    &owned_plan
                }
            };
            let ps_script = build_windows_helper_install_ps_script(src_bin, target_bin, plan_ref)?;
            let encoded = encode_powershell_utf16le(&ps_script);
            ElevationPlan::for_command(
                profile,
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded],
                "Install, configure, and start BroomieHelper Windows Service",
            )
            .ok_or_else(|| {
                BroomieError::Other(
                    "no elevation tool available to install broomie-helper".to_string(),
                )
            })
        }
    }
}

fn current_unix_uid_or_zero() -> u32 {
    #[cfg(unix)]
    {
        nix::unistd::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(windows)]
fn resolve_windows_current_user_sid() -> String {
    let output = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output();
    if let Ok(out) = output
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(last_col) = text.trim().rsplit(',').next() {
            let sid = last_col.trim().trim_matches('"');
            if sid.starts_with("S-1-") {
                return sid.to_string();
            }
        }
    }
    "S-1-5-32-544".to_string()
}

fn render_helper_template_for_os(
    profile: &PlatformProfile,
    helper_bin: &Path,
) -> Result<(String, String), BroomieError> {
    match profile.os {
        OsKind::Linux { .. } => {
            let uid = current_unix_uid_or_zero();
            Ok((
                SYSTEMD_HELPER_UNIT_NAME.to_string(),
                render_systemd_unit(helper_bin, uid),
            ))
        }
        OsKind::MacOs { .. } => {
            let uid = current_unix_uid_or_zero();
            let plan = render_macos_sm_app_service_plan(helper_bin, uid);
            Ok((MACOS_HELPER_LABEL.to_string(), plan.launchd_plist))
        }
        OsKind::Windows { .. } => {
            #[cfg(windows)]
            let sid = resolve_windows_current_user_sid();
            #[cfg(not(windows))]
            let sid = "S-1-5-32-544".to_string();
            let plan = render_windows_service_install_plan(helper_bin, &sid)
                .map_err(|e| BroomieError::Other(e.to_string()))?;
            Ok((
                WINDOWS_HELPER_SERVICE_NAME.to_string(),
                serde_json::to_string_pretty(&plan).unwrap_or_default(),
            ))
        }
    }
}

fn check_helper_service_installed(profile: &PlatformProfile) -> bool {
    match profile.os {
        OsKind::Linux { .. } => Path::new("/etc/systemd/system")
            .join(SYSTEMD_HELPER_UNIT_NAME)
            .exists(),
        OsKind::MacOs { .. } => Path::new("/Library/LaunchDaemons")
            .join(format!("{MACOS_HELPER_LABEL}.plist"))
            .exists(),
        OsKind::Windows { .. } => {
            #[cfg(windows)]
            {
                std::process::Command::new("sc.exe")
                    .args(["query", WINDOWS_HELPER_SERVICE_NAME])
                    .output()
                    .is_ok_and(|o| o.status.success())
            }
            #[cfg(not(windows))]
            {
                false
            }
        }
    }
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn format_ebpf_probe_mode(mode: &EbpfProbeMode) -> String {
    match mode {
        EbpfProbeMode::CoreEbpfActive => "CoreEbpfActive".to_string(),
        EbpfProbeMode::UserSpaceFallback { reason } => format!("UserSpaceFallback: {reason}"),
    }
}

impl super::RealCoreBackend {
    pub(super) async fn cmd_audit_mcp_security(
        &self,
        probe_live_schemas: bool,
        project_roots: Vec<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();

        let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let baselines = match open_storage_or_read_only(existing_storage, &db_path, &blocked)? {
                Some(db) => db
                    .list_mcp_baselines()
                    .unwrap_or_default()
                    .iter()
                    .map(baseline_record_to_pinned)
                    .collect(),
                None => Vec::new(),
            };
            let opts = McpSecurityAuditOptions {
                probe_live_schemas,
                project_roots,
                baselines,
                ..Default::default()
            };
            Ok(audit_mcp_security(&paths, &opts))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("audit mcp security join error: {e}")))??;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::McpSecurityAuditReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_audit_secret_hygiene_advanced(
        &self,
        max_files: usize,
        cel_filter: Option<String>,
        verify_live: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only && verify_live {
            return Err(BroomieError::Other(
                READ_ONLY_HELPER_OR_MUTATION_ERR.to_string(),
            ));
        }

        let paths = self.paths.clone();
        let options = SecretAuditOptions {
            max_files,
            cel_filter,
            verify_live,
        };
        let adv = tokio::task::spawn_blocking(move || {
            audit_secret_hygiene_advanced(&paths, &[], &options)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("audit secret hygiene adv join error: {e}")))?
        .map_err(BroomieError::from)?;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::SecretHygieneReady(Box::new(adv.report))).await;
        Ok(())
    }

    pub(super) async fn cmd_pin_mcp_baseline(
        &self,
        server_id: String,
        approve: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other(
                READ_ONLY_HELPER_OR_MUTATION_ERR.to_string(),
            ));
        }
        let paths = self.paths.clone();
        let storage = self.storage_arc();

        let (resolved_id, pinned) =
            tokio::task::spawn_blocking(move || -> Result<(String, bool), BroomieError> {
                let db = storage.as_deref().ok_or_else(|| {
                    BroomieError::Other(
                        "telemetry storage unavailable for mcp baseline pinning".to_string(),
                    )
                })?;

                if !approve {
                    let _ = db.delete_mcp_baseline(&server_id)?;
                    return Ok((server_id, false));
                }

                let existing_baselines: Vec<_> = db
                    .list_mcp_baselines()
                    .unwrap_or_default()
                    .iter()
                    .map(baseline_record_to_pinned)
                    .collect();
                let mut report = audit_mcp_security(
                    &paths,
                    &McpSecurityAuditOptions {
                        probe_live_schemas: false,
                        project_roots: Vec::new(),
                        baselines: existing_baselines.clone(),
                        ..Default::default()
                    },
                );
                let matched = report
                    .servers
                    .iter()
                    .find(|s| s.server_id == server_id || s.server_name == server_id)
                    .cloned();
                let srv = if let Some(s) = matched {
                    s
                } else {
                    report = audit_mcp_security(
                        &paths,
                        &McpSecurityAuditOptions {
                            probe_live_schemas: true,
                            project_roots: Vec::new(),
                            baselines: existing_baselines,
                            ..Default::default()
                        },
                    );
                    report
                        .servers
                        .into_iter()
                        .find(|s| s.server_id == server_id || s.server_name == server_id)
                        .ok_or_else(|| {
                            BroomieError::NotFound(format!(
                                "MCP server '{server_id}' was not found in discovered agent configs"
                            ))
                        })?
                };

                let now = Utc::now();
                let rec = McpBaselineRecord {
                    server_id: srv.server_id.clone(),
                    config_path: srv.config_path.to_string_lossy().into_owned(),
                    server_name: srv.server_name,
                    entrypoint_cmd: srv.entrypoint_cmd,
                    entrypoint_blake3: srv.entrypoint_blake3.clone(),
                    lockfile_blake3: srv.lockfile_blake3,
                    schema_blake3: srv.schema_blake3.unwrap_or(srv.entrypoint_blake3),
                    tools_count: srv.tools_count,
                    resources_count: srv.resources_count,
                    prompts_count: srv.prompts_count,
                    canonical_manifest: srv.canonical_manifest.unwrap_or_else(|| "{}".to_string()),
                    approved_at: now,
                    updated_at: now,
                };
                db.upsert_mcp_baseline(&rec)?;
                Ok((rec.server_id, true))
            })
            .await
            .map_err(|e| BroomieError::Other(format!("pin mcp baseline join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::McpBaselineUpdated {
                server_id: resolved_id,
                pinned,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_migrate_mcp_secret_to_keychain(
        &self,
        config_path: PathBuf,
        server_name: String,
        env_var: String,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only && !dry_run {
            return Err(BroomieError::Other(
                READ_ONLY_HELPER_OR_MUTATION_ERR.to_string(),
            ));
        }
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let storage = self.storage_arc();

        let result = tokio::task::spawn_blocking(
            move || -> Result<broomie_analyzer::McpSecretMigrationResult, BroomieError> {
                if dry_run {
                    return migrate_mcp_secrets_to_keychain(
                        &config_path,
                        &server_name,
                        &env_var,
                        &OsKeychainBackend,
                        None,
                        true,
                    )
                    .map_err(BroomieError::from);
                }

                let db = storage.as_deref().ok_or_else(|| {
                    BroomieError::Other(
                        "telemetry storage unavailable to persist pre-migration Vault backup"
                            .to_string(),
                    )
                })?;

                let watched_root = config_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| paths.home.clone());
                let mut vault_cfg: VaultConfig = cfg.vault_config;
                vault_cfg.enabled = true;
                if vault_cfg.vault_root.as_os_str().is_empty() {
                    vault_cfg.vault_root = paths.data_dir.join("vault");
                }
                if !vault_cfg.watched_dirs.iter().any(|d| d == &watched_root) {
                    vault_cfg.watched_dirs.push(watched_root.clone());
                }

                let existing_total_bytes = db.sum_vault_bytes()?;
                let src_size = std::fs::symlink_metadata(&config_path)
                    .map(|m| m.len())
                    .unwrap_or(0);
                let eviction_candidates: Vec<VaultSnapshotItem> =
                    if existing_total_bytes.saturating_add(src_size) > vault_cfg.max_total_bytes {
                        let excess = existing_total_bytes
                            .saturating_add(src_size)
                            .saturating_sub(vault_cfg.max_total_bytes);
                        let mut limit = 256usize;
                        loop {
                            let recs = db.list_vault_eviction_candidates(limit)?;
                            let fetched_len = recs.len();
                            let cand_sum: u64 = recs
                                .iter()
                                .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                            if cand_sum >= excess || fetched_len < limit {
                                break recs.iter().map(vault_record_to_item_local).collect();
                            }
                            limit = limit.saturating_mul(4);
                        }
                    } else {
                        Vec::new()
                    };

                // Mandatory Safety Sequence: CoW Recovery Vault backup + SQLite insert BEFORE rewrite.
                let protected = vault_protect_file_with_total(
                    &config_path,
                    &watched_root,
                    &vault_cfg,
                    existing_total_bytes,
                    &eviction_candidates,
                )?;
                for evicted_id in &protected.evicted_ids {
                    db.delete_vault_entry(evicted_id)?;
                }
                db.insert_vault_entry(&vault_item_to_record_local(&protected.outcome.entry))?;

                let mut res = migrate_mcp_secrets_to_keychain(
                    &config_path,
                    &server_name,
                    &env_var,
                    &OsKeychainBackend,
                    None,
                    false,
                )?;
                res.backup_path = Some(protected.outcome.entry.vault_path);
                res.used_cow_backup = protected.outcome.entry.used_cow_clone;
                Ok(res)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("migrate mcp secret join error: {e}")))??;

        Self::emit(&events, CoreEvent::McpSecretMigrated(Box::new(result))).await;
        Ok(())
    }

    pub(super) async fn cmd_deduplicate_worktree_reflinks(
        &self,
        repo_root: Option<PathBuf>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only && !dry_run {
            return Err(BroomieError::Other(
                READ_ONLY_HELPER_OR_MUTATION_ERR.to_string(),
            ));
        }

        let extra_roots = if repo_root.is_none() {
            vec![self.paths.home.clone()]
        } else {
            Vec::new()
        };
        let report = tokio::task::spawn_blocking(move || {
            deduplicate_worktree_dependency_dirs_live(repo_root.as_deref(), &extra_roots, dry_run)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("worktree reflink dedupe join error: {e}")))?;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(
            &events,
            CoreEvent::WorktreeReflinkDedupeCompleted(Box::new(report)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_propose_signed_cleanup_plan(
        &self,
        profile: ScanProfile,
        deletion_mode: DeletionMode,
        summary: String,
        persist: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only && persist {
            return Err(BroomieError::Other(
                READ_ONLY_HELPER_OR_MUTATION_ERR.to_string(),
            ));
        }

        let cfg = self.read_config();
        let (effective_filter, scan_home_projects) = Self::scan_params(profile, None);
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
        let summary_text = if summary.trim().is_empty() {
            format!(
                "Proposed {:?} cleanup of {} item(s) ({} bytes)",
                deletion_mode,
                plan.items.len(),
                plan.selected_bytes
            )
        } else {
            summary
        };
        let source_tool = if self.read_only {
            "broomie_mcp".to_string()
        } else {
            "broomie_core".to_string()
        };
        let proposal = build_signed_cleanup_proposal(
            &self.paths,
            plan,
            deletion_mode,
            source_tool,
            summary_text,
            PROPOSAL_DEFAULT_TTL_SECS,
        )?;

        if persist
            && !self.read_only
            && let Some(db) = self.storage_arc()
        {
            let rec = proposal_to_storage_record(&proposal, "pending")?;
            db.upsert_signed_cleanup_proposal(&rec)?;
        }

        Self::emit(
            &events,
            CoreEvent::SignedCleanupProposalReady(Box::new(proposal)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_verify_signed_cleanup_proposal(
        &self,
        uri_or_hash: String,
        raw_json: Option<String>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let guard = self.guard.clone();
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let cancel_bg = cancel.clone();

        let inspection = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let trimmed_uri = uri_or_hash.trim();
            let inline_json = raw_json.as_deref().or_else(|| {
                if trimmed_uri.starts_with('{') {
                    Some(trimmed_uri)
                } else {
                    None
                }
            });
            let proposal: SignedCleanupProposal = if let Some(raw) = inline_json {
                serde_json::from_str(raw).map_err(|err| {
                    BroomieError::Other(format!("invalid SignedCleanupProposal JSON: {err}"))
                })?
            } else {
                let hash = normalize_proposal_hash(&uri_or_hash);
                let db = open_storage_or_read_only(existing_storage, &db_path, &blocked)?
                    .ok_or_else(|| {
                        BroomieError::NotFound(format!("cleanup proposal '{hash}' not found"))
                    })?;
                let rec = db.get_signed_cleanup_proposal(&hash)?.ok_or_else(|| {
                    BroomieError::NotFound(format!("cleanup proposal '{hash}' not found"))
                })?;
                proposal_from_storage_record(&rec)?
            };
            let expected = if trimmed_uri.is_empty() || trimmed_uri.starts_with('{') {
                None
            } else {
                Some(uri_or_hash.as_str())
            };
            verify_signed_cleanup_proposal(&paths, &guard, &proposal, expected, &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("verify signed proposal join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::SignedCleanupProposalVerified(Box::new(inspection)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_apply_signed_cleanup_proposal(
        &self,
        proposal_hash: String,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only && !dry_run {
            return Err(BroomieError::Other(
                READ_ONLY_HELPER_OR_MUTATION_ERR.to_string(),
            ));
        }

        // Serialize live proposal transitions so two concurrent apply requests cannot race past
        // the `status == "pending"` check (CORE-09).
        let _apply_guard = if !dry_run {
            Some(self.proposal_apply_lock.lock().await)
        } else {
            None
        };

        let paths = self.paths.clone();
        let guard = self.guard.clone();
        let existing_storage = if dry_run {
            self.storage.clone()
        } else {
            self.storage_arc()
        };
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let cancel_bg = cancel.clone();
        let input = proposal_hash;

        let (proposal, db_for_restore) = tokio::task::spawn_blocking(
            move || -> Result<(SignedCleanupProposal, Option<Arc<StorageDb>>), BroomieError> {
                let trimmed = input.trim();
                let from_raw_json = trimmed.starts_with('{');

                let db_opt = if dry_run {
                    open_storage_or_read_only(existing_storage, &db_path, &blocked)?
                } else {
                    Some(existing_storage.ok_or_else(|| {
                        BroomieError::Other(
                            "telemetry storage unavailable for proposal execution".to_string(),
                        )
                    })?)
                };

                let (proposal, expected_uri): (SignedCleanupProposal, Option<String>) =
                    if from_raw_json {
                        let parsed: SignedCleanupProposal = serde_json::from_str(trimmed).map_err(
                            |err| {
                                BroomieError::Other(format!(
                                    "invalid SignedCleanupProposal JSON: {err}"
                                ))
                            },
                        )?;
                        if let Some(ref db) = db_opt
                            && let Some(existing_rec) =
                                db.get_signed_cleanup_proposal(&parsed.proposal_hash)?
                            && existing_rec.status != "pending"
                        {
                            return Err(BroomieError::Other(format!(
                                "refusing to replay signed cleanup proposal '{}': status is '{}' (expected 'pending')",
                                parsed.proposal_hash, existing_rec.status
                            )));
                        }
                        (parsed, None)
                    } else {
                        let norm_hash = normalize_proposal_hash(&input);
                        let db = db_opt.as_ref().ok_or_else(|| {
                            BroomieError::NotFound(format!(
                                "signed cleanup proposal '{norm_hash}' not found"
                            ))
                        })?;
                        let rec = db.get_signed_cleanup_proposal(&norm_hash)?.ok_or_else(|| {
                            BroomieError::NotFound(format!(
                                "signed cleanup proposal '{norm_hash}' not found"
                            ))
                        })?;
                        if rec.status != "pending" {
                            return Err(BroomieError::Other(format!(
                                "refusing to replay signed cleanup proposal '{norm_hash}': status is '{}' (expected 'pending')",
                                rec.status
                            )));
                        }
                        (proposal_from_storage_record(&rec)?, Some(input))
                    };

                let inspection = verify_signed_cleanup_proposal(
                    &paths,
                    &guard,
                    &proposal,
                    expected_uri.as_deref(),
                    &cancel_bg,
                )?;
                if !inspection.can_apply || inspection.status != ProposalVerifyStatus::Verified {
                    return Err(BroomieError::Other(format!(
                        "refusing to apply cleanup proposal '{}': status={:?} ({})",
                        proposal.proposal_hash,
                        inspection.status,
                        inspection.warnings.join("; ")
                    )));
                }

                if !dry_run {
                    let db = db_opt.as_ref().ok_or_else(|| {
                        BroomieError::Other(
                            "telemetry storage unavailable for proposal execution".to_string(),
                        )
                    })?;
                    match db.get_signed_cleanup_proposal(&proposal.proposal_hash)? {
                        Some(latest_rec) => {
                            if latest_rec.status != "pending" {
                                return Err(BroomieError::Other(format!(
                                    "refusing to replay signed cleanup proposal '{}': status is '{}' (expected 'pending')",
                                    proposal.proposal_hash, latest_rec.status
                                )));
                            }
                            db.mark_signed_cleanup_proposal_status(
                                &proposal.proposal_hash,
                                "applied",
                                Utc::now(),
                            )?;
                        }
                        None => {
                            let mut rec = proposal_to_storage_record(&proposal, "applied")?;
                            rec.acted_at = Some(Utc::now());
                            db.upsert_signed_cleanup_proposal(&rec)?;
                        }
                    }
                }

                Ok((proposal, db_opt))
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("apply signed proposal join error: {e}")))??;

        let exec_mode = if dry_run {
            DeletionMode::DryRun
        } else {
            proposal.deletion_mode
        };
        let proposal_hash_done = proposal.proposal_hash.clone();
        // When `self.read_only` is true, `self.storage` may hold a read-only SQLite handle; never
        // pass it into `execute_clean_with_progress` (which flushes audit rows even in DryRun).
        let clean_res = if self.read_only {
            let guard = self.guard.clone();
            let inspector = self.inspector.clone();
            let items = proposal.plan.items;
            let cancel_bg = cancel.clone();
            let events_bg = events.clone();
            tokio::task::spawn_blocking(move || {
                guard.execute_clean_with_progress(
                    &items,
                    exec_mode,
                    false,
                    inspector.as_ref(),
                    None,
                    &cancel_bg,
                    Some(&|completed, total, freed_bytes| {
                        if let Err(err) = events_bg.try_send(CoreEvent::CleanProgress {
                            completed,
                            total,
                            freed_bytes,
                        }) {
                            tracing::trace!(%err, "clean progress event dropped");
                        }
                    }),
                )
            })
            .await
            .map_err(|e| BroomieError::Other(format!("clean task join error: {e}")))?
        } else {
            self.run_clean_with_progress(proposal.plan.items, exec_mode, false, &events, &cancel)
                .await
        };

        let summary = match clean_res {
            Ok(summary) => {
                if !dry_run {
                    if summary.succeeded_count == 0
                        && summary.failed_count > 0
                        && let Some(db) = db_for_restore
                    {
                        drop(
                            tokio::task::spawn_blocking(move || {
                                db.mark_signed_cleanup_proposal_status(
                                    &proposal_hash_done,
                                    "pending",
                                    Utc::now(),
                                )
                            })
                            .await,
                        );
                    } else if summary.succeeded_count > 0 {
                        self.invalidate_disk_scan_metrics();
                    }
                }
                summary
            }
            Err(err) => {
                if !dry_run && let Some(db) = db_for_restore {
                    drop(
                        tokio::task::spawn_blocking(move || {
                            db.mark_signed_cleanup_proposal_status(
                                &proposal_hash_done,
                                "pending",
                                Utc::now(),
                            )
                        })
                        .await,
                    );
                }
                return Err(err);
            }
        };

        Self::emit(
            &events,
            CoreEvent::SignedCleanupProposalApplied(Box::new(summary)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_get_helper_status(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other(
                READ_ONLY_HELPER_OR_MUTATION_ERR.to_string(),
            ));
        }

        let cfg = self.read_config();
        let binary_path = resolve_helper_binary_path_for_os(&self.profile.os);
        let socket_endpoint = resolve_helper_socket_endpoint()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/run/broomie-helper/helper.sock".to_string());
        let install_target_bin =
            resolve_helper_install_target(&self.profile, binary_path.as_deref());
        let (service_name, rendered_template) =
            render_helper_template_for_os(&self.profile, &install_target_bin)?;
        let installed = check_helper_service_installed(&self.profile);
        let local_ebpf = probe_ebpf_support();

        let mut status = HelperServiceStatus {
            opt_in_enabled: cfg.helper_opt_in_enabled,
            binary_path: binary_path.clone(),
            socket_endpoint,
            service_name,
            installed,
            running: false,
            protocol_version: None,
            ebpf_mode: format_ebpf_probe_mode(&local_ebpf.mode),
            capabilities: None,
            rendered_service_template: Some(rendered_template),
            notes: Vec::new(),
        };

        if binary_path.is_none() {
            status.notes.push(
                "broomie-helper binary not found in trusted application or system directories."
                    .to_string(),
            );
        }

        if cfg.helper_opt_in_enabled {
            match HelperClient::from_env() {
                Ok(client) => {
                    match tokio::time::timeout(Duration::from_millis(500), client.ping()).await {
                        Ok(Ok((ver, caps))) => {
                            status.running = true;
                            status.protocol_version = Some(ver);
                            status.ebpf_mode = format_ebpf_probe_mode(&caps.ebpf_mode);
                            status.capabilities = Some(caps);
                        }
                        Ok(Err(err)) => {
                            status.notes.push(format!(
                                "Helper ping failed (service may be stopped): {err}"
                            ));
                        }
                        Err(_) => {
                            status
                                .notes
                                .push("Helper ping timed out after 500ms.".to_string());
                        }
                    }
                }
                Err(err) => {
                    status
                        .notes
                        .push(format!("Helper socket configuration invalid: {err}"));
                }
            }
        } else {
            status.notes.push(
                "Helper IPC is opt-in disabled (`helper_opt_in_enabled = false`).".to_string(),
            );
        }

        Self::emit(&events, CoreEvent::HelperStatusReady(Box::new(status))).await;
        Ok(())
    }

    pub(super) async fn cmd_install_helper_service(
        &self,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other(
                READ_ONLY_HELPER_OR_MUTATION_ERR.to_string(),
            ));
        }
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let resolved_bin = resolve_helper_binary_path_for_os(&self.profile.os);
        if !dry_run && resolved_bin.is_none() {
            return Err(BroomieError::NotFound(
                "could not locate `broomie-helper` binary in trusted application or system directories"
                    .to_string(),
            ));
        }

        let target_bin = resolve_helper_install_target(&self.profile, resolved_bin.as_deref());
        let (service_name, rendered) = render_helper_template_for_os(&self.profile, &target_bin)?;
        let socket_endpoint = resolve_helper_socket_endpoint()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/run/broomie-helper/helper.sock".to_string());

        if dry_run {
            let status = HelperServiceStatus {
                opt_in_enabled: self.read_config().helper_opt_in_enabled,
                binary_path: resolved_bin,
                socket_endpoint,
                service_name,
                installed: check_helper_service_installed(&self.profile),
                running: false,
                protocol_version: None,
                ebpf_mode: format_ebpf_probe_mode(&probe_ebpf_support().mode),
                capabilities: None,
                rendered_service_template: Some(rendered),
                notes: vec![
                    "Dry-run: rendered helper service template without modifying system files."
                        .to_string(),
                ],
            };
            Self::emit(&events, CoreEvent::HelperStatusReady(Box::new(status))).await;
            return Ok(());
        }

        let src_bin = resolved_bin.ok_or_else(|| {
            BroomieError::NotFound(
                "could not locate `broomie-helper` binary in trusted application or system directories"
                    .to_string(),
            )
        })?;
        let profile = self.profile.clone();
        let elevation_runner = self.elevation_runner.clone();
        let cancel_bg = cancel.clone();
        let rendered_clone = rendered.clone();

        tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
            let plan =
                build_helper_install_plan(&profile, &src_bin, &target_bin, &rendered_clone, None)?;

            match elevation_runner.execute(
                &plan,
                &ElevationCredential::NativePrompt,
                ELEVATION_TIMEOUT,
                &|| cancel_bg.is_cancelled(),
            ) {
                ElevationExecOutcome::Succeeded => Ok(()),
                ElevationExecOutcome::AuthFailed(msg) | ElevationExecOutcome::Failed(msg) => Err(
                    BroomieError::Other(format!("failed to install broomie-helper service: {msg}")),
                ),
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("install helper service join error: {e}")))??;

        let mut cfg = self.read_config();
        cfg.helper_opt_in_enabled = true;
        {
            let _save_guard = self.config_save_lock.lock().await;
            let paths = self.paths.clone();
            let cfg_to_save = cfg.clone();
            tokio::task::spawn_blocking(move || cfg_to_save.save(&paths))
                .await
                .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))??;
            self.write_config(cfg);
        }
        self.cmd_get_helper_status(events).await
    }

    pub(super) async fn cmd_uninstall_helper_service(
        &self,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other(
                READ_ONLY_HELPER_OR_MUTATION_ERR.to_string(),
            ));
        }
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let resolved_bin = resolve_helper_binary_path_for_os(&self.profile.os);
        let install_target_bin =
            resolve_helper_install_target(&self.profile, resolved_bin.as_deref());
        let (service_name, rendered) =
            render_helper_template_for_os(&self.profile, &install_target_bin)?;
        let socket_endpoint = resolve_helper_socket_endpoint()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/run/broomie-helper/helper.sock".to_string());

        if dry_run {
            let status = HelperServiceStatus {
                opt_in_enabled: self.read_config().helper_opt_in_enabled,
                binary_path: resolved_bin,
                socket_endpoint,
                service_name,
                installed: check_helper_service_installed(&self.profile),
                running: false,
                protocol_version: None,
                ebpf_mode: format_ebpf_probe_mode(&probe_ebpf_support().mode),
                capabilities: None,
                rendered_service_template: Some(rendered),
                notes: vec![
                    "Dry-run: would disable and remove broomie-helper system service.".to_string(),
                ],
            };
            Self::emit(&events, CoreEvent::HelperStatusReady(Box::new(status))).await;
            return Ok(());
        }

        let profile = self.profile.clone();
        let elevation_runner = self.elevation_runner.clone();
        let cancel_bg = cancel.clone();

        tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
            let plan = build_helper_uninstall_plan(&profile).ok_or_else(|| {
                BroomieError::Other(
                    "no elevation tool available to uninstall broomie-helper".to_string(),
                )
            })?;

            match elevation_runner.execute(
                &plan,
                &ElevationCredential::NativePrompt,
                ELEVATION_TIMEOUT,
                &|| cancel_bg.is_cancelled(),
            ) {
                ElevationExecOutcome::Succeeded => Ok(()),
                ElevationExecOutcome::AuthFailed(msg) | ElevationExecOutcome::Failed(msg) => {
                    Err(BroomieError::Other(format!(
                        "failed to uninstall broomie-helper service: {msg}"
                    )))
                }
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("uninstall helper service join error: {e}")))??;

        let mut cfg = self.read_config();
        cfg.helper_opt_in_enabled = false;
        {
            let _save_guard = self.config_save_lock.lock().await;
            let paths = self.paths.clone();
            let cfg_to_save = cfg.clone();
            tokio::task::spawn_blocking(move || cfg_to_save.save(&paths))
                .await
                .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))??;
            self.write_config(cfg);
        }
        self.cmd_get_helper_status(events).await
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

    #[test]
    fn core12_build_subcommand_elevation_plan_handles_every_elevation_tool() {
        for (tool, supports_pw) in [
            (ElevationTool::Pkexec, true),
            (ElevationTool::Sudo, true),
            (ElevationTool::Osascript, true),
            (ElevationTool::WindowsUac, false),
        ] {
            let base = build_elevation_plan_with_tool(
                tool,
                supports_pw,
                "btrfs",
                &["balance", "start", "-musage=50", "/"],
                "base balance",
            )
            .expect("build base plan");

            let sub =
                build_subcommand_elevation_plan(&base, "fstrim", &["-v", "/"], "Trim freed blocks")
                    .expect("build subcommand plan");

            assert_eq!(sub.tool, tool);
            assert_eq!(sub.supports_password_stdin, supports_pw);
            assert_eq!(
                sub.target_command(),
                Some(("fstrim", &["-v".to_string(), "/".to_string()][..]))
            );
            assert_ne!(sub.args, base.args, "subcommand must not reuse base args");
            match tool {
                ElevationTool::Pkexec | ElevationTool::Sudo => {
                    assert_eq!(sub.args, vec!["fstrim", "-v", "/"]);
                }
                ElevationTool::Osascript => {
                    assert_eq!(sub.command, "osascript");
                    assert_eq!(sub.args.len(), 2);
                    assert!(sub.args[1].contains("fstrim"));
                    assert!(!sub.args[1].contains("btrfs"));
                }
                ElevationTool::WindowsUac => {
                    assert_eq!(sub.command, "powershell");
                    assert_eq!(sub.args.len(), 3);
                    assert_eq!(sub.args[1], "-EncodedCommand");
                }
            }
        }
    }

    #[test]
    fn core11_linux_package_uninstallers_route_through_elevated_runner() {
        use broomie_platform::{MockElevationRunner, SysProcessBackend};
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let linux_prof = PlatformProfile {
            os: OsKind::Linux(broomie_platform::LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "linux-uninstall-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        };
        let guard = SafetyGuard::new(&paths, linux_prof.privilege);
        let sys: Arc<dyn ProcessInspector> = Arc::new(SysProcessBackend::new());
        let cancel = CancellationToken::new();

        for (source, pkg, expected_prog, expected_args) in [
            (
                AppSource::Pacman,
                "htop",
                "pacman",
                vec!["-Rs", "--noconfirm", "htop"],
            ),
            (
                AppSource::Apt,
                "curl",
                "apt-get",
                vec!["remove", "-y", "curl"],
            ),
            (AppSource::Dnf, "jq", "dnf", vec!["remove", "-y", "jq"]),
        ] {
            let app = InstalledApp {
                name: pkg.to_string(),
                identifier: pkg.to_string(),
                version: Some("1.0".to_string()),
                install_path: None,
                estimated_size_bytes: Some(4096),
                installed_at: None,
                source,
                icon_path: None,
            };

            let runner = Arc::new(MockElevationRunner::new());
            let elevation_runner: Arc<dyn ElevationRunner> = runner.clone();
            let (tx, _rx) = mpsc::channel(8);

            // DryRun succeeds without executing elevation runner.
            let (dry_sum, _, _) = execute_uninstall_against_apps(
                &linux_prof,
                &paths,
                &guard,
                &elevation_runner,
                &sys,
                None,
                &tx,
                &cancel,
                std::slice::from_ref(&app),
                pkg,
                false,
                DeletionMode::DryRun,
                false,
                None,
            )
            .expect("dry run linux pkg uninstall");
            assert_eq!(dry_sum.succeeded_count, 1);
            assert!(runner.executed_commands().is_empty());

            // Permanent executes through ElevationRunner (no longer skipped by unprivileged path).
            let (live_sum, _, _) = execute_uninstall_against_apps(
                &linux_prof,
                &paths,
                &guard,
                &elevation_runner,
                &sys,
                None,
                &tx,
                &cancel,
                std::slice::from_ref(&app),
                pkg,
                false,
                DeletionMode::Permanent,
                false,
                None,
            )
            .expect("permanent linux pkg uninstall");
            assert_eq!(live_sum.succeeded_count, 1);
            assert_eq!(live_sum.skipped_count, 0);
            let execs = runner.executed_commands();
            assert_eq!(execs.len(), 1);
            assert_eq!(execs[0].0, "pkexec");
            assert_eq!(execs[0].1[0], expected_prog);
            assert_eq!(&execs[0].1[1..], expected_args.as_slice());
        }
    }

    #[test]
    fn core06_helper_discovery_ignores_path_and_install_plans_harden_unix_macos_windows() {
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");

        // 1. macOS app bundle `../Library/LaunchServices/dev.broomie.helper` discovery.
        let bundle_macos = tmp.path().join("Broomie.app/Contents/MacOS");
        let bundle_ls = tmp
            .path()
            .join("Broomie.app/Contents/Library/LaunchServices");
        std::fs::create_dir_all(&bundle_macos).expect("mkdir macos");
        std::fs::create_dir_all(&bundle_ls).expect("mkdir ls");
        let bundle_exe = bundle_macos.join("broomie");
        let bundle_helper = bundle_ls.join("dev.broomie.helper");
        std::fs::write(&bundle_exe, b"cli").expect("write cli");
        std::fs::write(&bundle_helper, b"helper").expect("write helper");

        let mac_os = OsKind::MacOs {
            version: "15.0".to_string(),
        };
        let found_mac = resolve_helper_binary_path_from(&bundle_exe, None, None, &mac_os);
        assert_eq!(found_mac.as_deref(), Some(bundle_helper.as_path()));

        // 2. Sibling discovery works; symlinks are rejected; user temp binary fails Unix root trust check.
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
        let sib_cli = bin_dir.join("broomie");
        let sib_helper = bin_dir.join("broomie-helper");
        std::fs::write(&sib_cli, b"cli").expect("write sib cli");
        std::fs::write(&sib_helper, b"helper").expect("write sib helper");

        let lin_os = OsKind::Linux(broomie_platform::LinuxDistro::Arch);
        assert_eq!(
            resolve_helper_binary_path_from(&sib_cli, None, None, &lin_os).as_deref(),
            Some(sib_helper.as_path())
        );

        #[cfg(unix)]
        {
            assert!(
                verify_unix_trusted_binary_and_parents(&sib_helper).is_err(),
                "user-owned binary in temp dir must fail root/permission check"
            );
            let sym_dir = tmp.path().join("sym");
            std::fs::create_dir_all(&sym_dir).expect("mkdir sym");
            let sym_cli = sym_dir.join("broomie");
            let sym_helper = sym_dir.join("broomie-helper");
            std::fs::write(&sym_cli, b"cli").expect("write sym cli");
            std::os::unix::fs::symlink(&sib_helper, &sym_helper).expect("symlink helper");
            assert_ne!(
                resolve_helper_binary_path_from(&sym_cli, None, None, &lin_os).as_deref(),
                Some(sym_helper.as_path()),
                "symlinked helper candidate must be rejected"
            );
        }

        // 3. Linux install plan copies to /usr/local/libexec/broomie-helper and stages inside /etc/systemd/system.
        let lin_prof = PlatformProfile {
            os: lin_os,
            arch: "x86_64".to_string(),
            hostname: "h".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Pkexec],
        };
        let target_unix = Path::new(TRUSTED_UNIX_HELPER_INSTALL_PATH);
        let (_, unit_txt) =
            render_helper_template_for_os(&lin_prof, target_unix).expect("linux helper unit");
        let lin_plan =
            build_helper_install_plan(&lin_prof, &sib_helper, target_unix, &unit_txt, None)
                .expect("linux install plan");
        let lin_script = lin_plan
            .target_command()
            .and_then(|(_, a)| a.last())
            .expect("script arg");
        assert!(lin_script.contains("install -o root -g root -m 0755"));
        assert!(lin_script.contains("/usr/local/libexec/broomie-helper"));
        assert!(lin_script.contains("mktemp /etc/systemd/system/.broomie-helper.service"));
        assert!(!lin_script.contains("data_dir"));

        // 4. macOS install plan runs bootout before bootstrap and kickstart -k afterwards.
        let mac_prof = PlatformProfile {
            os: mac_os,
            arch: "aarch64".to_string(),
            hostname: "h".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Osascript],
        };
        let (_, plist_txt) =
            render_helper_template_for_os(&mac_prof, target_unix).expect("mac helper plist");
        let mac_plan =
            build_helper_install_plan(&mac_prof, &bundle_helper, target_unix, &plist_txt, None)
                .expect("mac install plan");
        let mac_cmd = mac_plan
            .target_command()
            .and_then(|(_, a)| a.last())
            .expect("mac script");
        assert!(mac_cmd.contains("install -o root -g wheel -m 0755"));
        let bootout_pos = mac_cmd
            .find("launchctl bootout system/dev.broomie.helper")
            .expect("bootout");
        let bootstrap_pos = mac_cmd
            .find("launchctl bootstrap system")
            .expect("bootstrap");
        let kickstart_pos = mac_cmd
            .find("launchctl kickstart -k system/dev.broomie.helper")
            .expect("kickstart");
        assert!(bootout_pos < bootstrap_pos && bootstrap_pos < kickstart_pos);

        // 5. Windows install script runs sc_create_args, sc_privs_args, and sc.exe start BroomieHelper.
        let win_prof = win_user_profile();
        let win_src = tmp.path().join("broomie-helper.exe");
        std::fs::write(&win_src, b"mz").expect("write win helper");
        let win_dst = PathBuf::from(r"C:\Program Files\Broomie\broomie-helper.exe");
        let win_svc = render_windows_service_install_plan(&win_dst, "S-1-5-21-100-200-300-1001")
            .expect("win service plan");
        let win_script =
            build_windows_helper_install_ps_script(&win_src, &win_dst, &win_svc).expect("win ps");
        assert!(win_script.contains("Copy-Item -LiteralPath $src -Destination $dst -Force"));
        assert!(win_script.contains("$createArgs=@("));
        assert!(win_script.contains("$privsArgs=@("));
        assert!(win_script.contains("sc.exe start BroomieHelper"));
        let win_plan = build_helper_install_plan(&win_prof, &win_src, &win_dst, "", Some(&win_svc))
            .expect("win plan");
        assert_eq!(win_plan.target_program, "powershell.exe");

        // 6. Windows helper uninstall plan uses powershell.exe -EncodedCommand (never cmd.exe /C).
        let uninst_ps = build_windows_helper_uninstall_ps_script();
        assert!(uninst_ps.contains("& sc.exe stop BroomieHelper"));
        assert!(uninst_ps.contains("& sc.exe delete BroomieHelper"));
        let uninst_plan = build_helper_uninstall_plan(&win_prof).expect("win uninstall plan");
        assert_eq!(uninst_plan.target_program, "powershell.exe");
        assert_eq!(
            uninst_plan.target_args.get(0..3),
            Some(
                [
                    "-NoProfile".to_string(),
                    "-NonInteractive".to_string(),
                    "-EncodedCommand".to_string(),
                ]
                .as_slice()
            )
        );
        assert_eq!(
            uninst_plan.target_args.get(3).map(String::as_str),
            Some(encode_powershell_utf16le(&uninst_ps).as_str())
        );
        assert_ne!(uninst_plan.target_program, "cmd.exe");
    }

    #[test]
    fn core07_elevated_wsl_vhdx_runner_elevates_only_compaction_commands_without_env_loss() {
        use broomie_platform::MockElevationRunner;
        use std::sync::Mutex;

        let win_prof = win_user_profile();
        type CapturedTargets = Arc<Mutex<Vec<(String, Vec<String>)>>>;
        let captured_targets: CapturedTargets = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured_targets);
        let runner_ok = Arc::new(
            MockElevationRunner::new().with_outcome_override(move |plan| {
                captured_clone
                    .lock()
                    .unwrap()
                    .push((plan.target_program.clone(), plan.target_args.clone()));
                None
            }),
        );
        let elevated_runner = ElevatedWslVhdxCompactRunner {
            profile: win_prof,
            elevation_runner: runner_ok.clone(),
            cancel: CancellationToken::new(),
        };

        let vhdx = r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx";
        let (code, _, _) = elevated_runner
            .run_step(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Optimize-VHD -Path $env:BROOMIE_VHDX_PATH -Mode Full",
                ],
                &[("BROOMIE_VHDX_PATH", vhdx)],
                Duration::from_secs(10),
            )
            .expect("elevated powershell step");
        assert_eq!(code, 0);

        let (code_dp, _, _) = elevated_runner
            .run_step(
                "diskpart.exe",
                &["/s", r"C:\Windows\Temp\compact.txt"],
                &[],
                Duration::from_secs(10),
            )
            .expect("elevated diskpart step");
        assert_eq!(code_dp, 0);

        assert!(
            elevated_runner
                .run_step("cmd.exe", &["/c", "whoami"], &[], Duration::from_secs(10))
                .is_err(),
            "unexpected compaction program must fail closed"
        );

        let cmds = runner_ok.executed_commands();
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].0, "powershell");
        assert!(cmds[0].1.iter().any(|a| a == "-EncodedCommand"));
        let targets = captured_targets.lock().unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].0, "powershell.exe");
        // Verify Base64-encoded VHDX path was embedded into PowerShell command instead of relying
        // on $env:BROOMIE_VHDX_PATH across UAC boundary.
        let expected_b64 = encode_base64(vhdx.as_bytes());
        assert!(
            targets[0]
                .1
                .iter()
                .any(|arg| arg.contains(&expected_b64) && !arg.contains("$env:BROOMIE_VHDX_PATH"))
        );
        assert_eq!(targets[1].0, "diskpart.exe");
        assert_eq!(
            targets[1].1,
            vec!["/s".to_string(), r"C:\Windows\Temp\compact.txt".to_string()]
        );
    }

    #[test]
    fn core05_server_reconstructs_elevation_plan_and_rejects_mismatched_caller_plans() {
        use crate::{OptimizationCategory, OptimizationSeverity, OptimizationSummary};
        use broomie_platform::{MockElevationRunner, SysProcessBackend};
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
        let sys = SysProcessBackend::new();
        let cancel = CancellationToken::new();

        let mac_prof = PlatformProfile {
            os: OsKind::MacOs {
                version: "15.0".to_string(),
            },
            arch: "aarch64".to_string(),
            hostname: "mac-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::Osascript, ElevationTool::Sudo],
        };

        // Caller sends valid `target_program` + `target_args` for `opt.macos.dns_flush`,
        // but tampers with `ElevationPlan.command` and `ElevationPlan.args` (`sh -c evil`).
        let mut tampered_plan = ElevationPlan::for_command(
            &mac_prof,
            "sh",
            &[
                "-c",
                "dscacheutil -flushcache && killall -HUP mDNSResponder",
            ],
            "flush dns",
        )
        .expect("plan");
        tampered_plan.command = "sh".to_string();
        tampered_plan.args = vec!["-c".to_string(), "id > /tmp/evil".to_string()];

        let rec = OptimizationRecommendation {
            id: "opt.macos.dns_flush".to_string(),
            title: "Flush DNS".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "test".to_string(),
                evidence: Vec::new(),
                why_it_matters: "test".to_string(),
                expected_outcome: "test".to_string(),
                rollback_note: None,
            },
            action: OptimizationAction::Command {
                program: "sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "dscacheutil -flushcache && killall -HUP mDNSResponder".to_string(),
                ],
                requires_elevation: Some(tampered_plan),
            },
            reversible: true,
        };

        let runner = MockElevationRunner::new();
        let res = execute_optimization_command_impl(
            &rec,
            false,
            &ElevationCredential::NativePrompt,
            Some(&mac_prof),
            PrivilegeLevel::User,
            &runner,
            &sys,
            &guard,
            None,
            &cancel,
            None,
            None,
        )
        .expect("reconstructed execution");
        assert_eq!(res.outcome, OptimizationOutcome::Applied);
        let executed = runner.executed_commands();
        assert_eq!(executed.len(), 1);
        // Must have executed server-reconstructed osascript, NOT caller's `sh -c "id > /tmp/evil"`.
        assert_eq!(executed[0].0, "osascript");
        assert!(!executed[0].1.iter().any(|a| a.contains("/tmp/evil")));
        assert!(
            executed[0]
                .1
                .iter()
                .any(|a| a.contains("dscacheutil -flushcache"))
        );
    }
}
