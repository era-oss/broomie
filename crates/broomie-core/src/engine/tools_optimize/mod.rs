#[cfg(feature = "mutating-engine")]
pub(in crate::engine::tools_optimize) use std::ffi::OsStr;
pub(in crate::engine::tools_optimize) use std::path::{Component, Path, PathBuf};
pub(in crate::engine::tools_optimize) use std::sync::Arc;
pub(in crate::engine::tools_optimize) use std::time::Duration;

pub(in crate::engine::tools_optimize) use crate::events::CoreBackend;
pub(in crate::engine::tools_optimize) use broomie_analyzer::{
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
pub(in crate::engine::tools_optimize) use broomie_cleaners::dev::vm_compact::is_valid_vm_instance_name;
pub(in crate::engine::tools_optimize) use broomie_cleaners::{
    CleanItem, CleanMethod, CleanerCategory, RiskLevel, ScanContext, merge_whitelist_excludes,
};
#[cfg(feature = "mutating-engine")]
pub(in crate::engine::tools_optimize) use broomie_helper::{
    EbpfProbeMode, HelperClient, MACOS_HELPER_LABEL, SYSTEMD_HELPER_UNIT_NAME,
    WINDOWS_HELPER_SERVICE_NAME, WindowsHelperServicePlan, probe_ebpf_support,
    render_macos_sm_app_service_plan, render_systemd_unit, render_windows_service_install_plan,
    resolve_helper_socket_endpoint,
};
pub(in crate::engine::tools_optimize) use broomie_platform::permissions::{
    SystemPermissionsSnapshot, probe_system_permissions,
};
pub(in crate::engine::tools_optimize) use broomie_platform::{
    ElevationCredential, ElevationExecOutcome, ElevationPlan, ElevationRunner, ElevationTool,
    OsKeychainBackend, OsKind, PlatformProfile, PrivilegeLevel, ProcessInspector, StandardPaths,
    probe_volume_sanitization_profile,
};
// Only `sync_installed_macos_helper_for_bundle` (macOS, `mutating-engine`) calls it.
#[cfg(all(target_os = "macos", feature = "mutating-engine"))]
pub(in crate::engine::tools_optimize) use broomie_platform::SystemElevationRunner;
pub(in crate::engine::tools_optimize) use broomie_recovery::{
    VaultConfig, VaultSnapshotItem, vault_protect_file_with_total,
};
#[cfg(unix)]
pub(in crate::engine::tools_optimize) use broomie_storage::PrivacyRollbackRecord;
pub(in crate::engine::tools_optimize) use broomie_storage::{
    AuditRecord, McpBaselineRecord, StorageDb, VaultEntryRecord,
};
pub(in crate::engine::tools_optimize) use chrono::Utc;
pub(in crate::engine::tools_optimize) use tokio::sync::mpsc;
pub(in crate::engine::tools_optimize) use tokio_util::sync::CancellationToken;

pub(in crate::engine::tools_optimize) use crate::autostart::{
    AutoStartMode, autostart_status, set_autostart,
};
pub(in crate::engine::tools_optimize) use crate::config::{
    BroomieConfig, DeletionMode, ScanProfile,
};
pub(in crate::engine::tools_optimize) use crate::daemon::{
    DaemonUpdatePrepOutcome, check_daemon_busy_for_self_update, prepare_daemon_for_self_update,
    resolve_daemon_endpoint,
};
pub(in crate::engine::tools_optimize) use crate::engine::monitor_agents::baseline_record_to_pinned;
pub(in crate::engine::tools_optimize) use crate::engine::open_storage_or_read_only;
pub(in crate::engine::tools_optimize) use crate::error::{BroomieError, SafetyError};
#[cfg(feature = "mutating-engine")]
pub(in crate::engine::tools_optimize) use crate::events::HelperServiceStatus;
pub(in crate::engine::tools_optimize) use crate::events::{
    CleanItemOutcome, CleanSummary, CoreEvent, VirusTotalHashVerdict,
};
pub(in crate::engine::tools_optimize) use crate::optimizer::{
    OptimizationAction, OptimizationApplyResult, OptimizationOutcome, OptimizationRecommendation,
    OptimizationRegistry, OptimizationRisk, OptimizeContext, OsWslVhdxCompactRunner,
    WslVhdxCompactRunner, btrfs_mount_supports_discard, execute_wsl_vhdx_compaction_with_runner,
    parse_fstrim_verbose_summary, probe_paccache_dry_run_preview,
    verify_sqlite_vacuum_safe_at_apply,
};
pub(in crate::engine::tools_optimize) use crate::plan::build_cleanup_plan;
pub(in crate::engine::tools_optimize) use crate::proposal::{
    PROPOSAL_DEFAULT_TTL_SECS, ProposalVerifyStatus, SignedCleanupProposal,
    build_signed_cleanup_proposal, normalize_proposal_hash, proposal_from_storage_record,
    proposal_to_storage_record, verify_signed_cleanup_proposal,
};
pub(in crate::engine::tools_optimize) use crate::safety::{
    DEFAULT_CLI_TIMEOUT, ELEVATION_TIMEOUT, ELEVATION_VALIDATE_TIMEOUT, SafetyGuard,
    clean_item_from_remnant, run_bounded_cli_command,
};
pub(in crate::engine::tools_optimize) use crate::slim::{
    SlimExecutionOutcome, build_slim_execution_plan, execute_bundle_slim_with_runner,
    scan_universal_apps,
};
pub(in crate::engine::tools_optimize) use crate::touchid::{
    TouchIdStatus, build_touchid_elevation_plan, inspect_touchid_status, render_sudo_local_with_tid,
};
pub(in crate::engine::tools_optimize) use crate::update::{
    UpdateApplyResult, UpdatePackage, host_dist_target_triple,
};
pub(in crate::engine::tools_optimize) use crate::update_install::{
    SelfUpdateRequest, UpdateProgress, UpdateStage, detect_update_install_target,
    run_self_update_with_pre_swap,
};
pub(in crate::engine::tools_optimize) use crate::upgrade::execute_universal_upgrade_plan;

pub(in crate::engine::tools_optimize) use super::RealCoreBackend;

pub(crate) mod helper_service;
mod optimize_exec;
mod proposals;
mod security_audit;
mod uninstaller;
mod updates;

#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use optimize_exec::{
    OPT_LONG_TIMEOUT, execute_optimization_command_with_probes,
    validate_server_optimization_recommendation, verify_btrfs_balance_preflight_from_status,
    verify_btrfs_command,
};
#[cfg(any(test, feature = "test-support"))]
pub(in crate::engine) use optimize_exec::{format_optimization_command, optimization_risk_str};
pub use security_audit::parse_virustotal_file_json;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use security_audit::{normalize_virustotal_sha256, validate_virustotal_opt_in};
pub use uninstaller::app_uninstall_item_preview;
use uninstaller::is_bundle_owned_by_current_user;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use updates::merge_upgrade_policy;

impl RealCoreBackend {
    pub(super) async fn cmd_probe_system_permissions(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let has_passwordless = <Self as CoreBackend>::has_passwordless_elevation(self);
        let lang = self.read_config().lang;
        let snapshot = tokio::task::spawn_blocking(move || -> SystemPermissionsSnapshot {
            probe_system_permissions(&profile, &paths, has_passwordless, true, None, lang)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("probe system permissions join error: {e}")))?;
        Self::emit(&events, CoreEvent::SystemPermissionsProbed(snapshot)).await;
        Ok(())
    }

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
                            let os_args: Vec<&std::ffi::OsStr> =
                                args.iter().map(|s| std::ffi::OsStr::new(s.as_str())).collect();
                            match broomie_platform::run_command_bounded_os(
                                prog,
                                &os_args,
                                &[],
                                std::time::Duration::from_secs(120),
                                256 * 1024,
                            ) {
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

    pub(super) async fn cmd_compact_wsl_vhdx(
        &self,
        prune_docker: bool,
        distros: Vec<String>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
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

pub(super) fn encode_base64(input: &[u8]) -> String {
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

#[cfg(feature = "mutating-engine")]
pub(super) fn encode_powershell_utf16le(script: &str) -> String {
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

pub(super) fn vault_record_to_item_local(rec: &VaultEntryRecord) -> VaultSnapshotItem {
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
        used_hardlink: false,
    }
}

pub(super) fn vault_item_to_record_local(item: &VaultSnapshotItem) -> VaultEntryRecord {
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
