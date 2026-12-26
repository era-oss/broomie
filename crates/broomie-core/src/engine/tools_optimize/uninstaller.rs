use super::updates::is_safe_linux_pkg_identifier;
use super::*;
use crate::pre_mutation::{PreMutationGuard, PreMutationPlan};

pub(in crate::engine) fn resolve_uninstall_refusal(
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

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_uninstall_against_apps(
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
    execute_uninstall_against_apps_with_pre_mutation(
        profile,
        paths,
        guard,
        None,
        elevation_runner,
        inspector,
        storage,
        events_bg,
        cancel_bg,
        apps,
        app_id_for_task,
        remnants_only,
        mode,
        keep_data,
        selected_remnant_paths,
        false,
        &ElevationCredential::NativePrompt,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_uninstall_against_apps_with_pre_mutation(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    guard: &SafetyGuard,
    pre_mutation_guard: Option<&PreMutationGuard>,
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
    allow_permanent_for_elevated: bool,
    credential: &ElevationCredential,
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

    let coalescer = tokio::runtime::Handle::try_current()
        .ok()
        .map(|_| crate::engine::CoalescingProgressSender::spawn(events_bg.clone()));
    let coalescer_handle = coalescer.as_ref().map(|c| c.handle());
    let progress_cb = |completed: usize, total: usize, freed_bytes: u64| {
        let ev = CoreEvent::CleanProgress {
            completed,
            total,
            freed_bytes,
        };
        if let Some(ref handle) = coalescer_handle {
            handle.update(ev);
        } else if let Err(err) = events_bg.try_send(ev) {
            tracing::trace!(%err, "clean progress event dropped");
        }
    };

    let snapshot_ref_json = if let Some(pm_guard) = pre_mutation_guard {
        let snap_label = matched_app
            .map(|a| a.name.as_str())
            .unwrap_or(app_id_for_task);
        let plan = PreMutationPlan::for_uninstall(snap_label, &items, mode);
        pm_guard.protect(&plan)?.snapshot_ref_json
    } else {
        None
    };

    let summary = if use_elevated {
        guard.execute_clean_elevated_with_options_and_snapshot(
            &items,
            mode,
            false,
            allow_permanent_for_elevated,
            credential,
            elevation_runner.as_ref(),
            inspector.as_ref(),
            storage.map(Arc::as_ref),
            cancel_bg,
            Some(&progress_cb),
            snapshot_ref_json.as_deref(),
        )?
    } else {
        guard.execute_clean_with_progress_and_snapshot(
            &items,
            mode,
            false,
            inspector.as_ref(),
            storage.map(Arc::as_ref),
            cancel_bg,
            Some(&progress_cb),
            snapshot_ref_json.as_deref(),
        )?
    };
    let refs = scan_config_references(&paths.home, &tokens);
    Ok((summary, refs, official_warning))
}

impl RealCoreBackend {
    pub(in crate::engine) async fn cmd_list_installed_apps(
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

    pub(in crate::engine) async fn cmd_find_app_remnants(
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

    pub(in crate::engine) async fn cmd_scan_app_leftovers(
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
    pub(in crate::engine) async fn cmd_uninstall_app(
        &self,
        app_identifier: String,
        remnants_only: bool,
        mode: DeletionMode,
        keep_data: bool,
        selected_remnant_paths: Option<Vec<PathBuf>>,
        credential: ElevationCredential,
        allow_permanent_for_elevated: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let guard = self.guard.clone();
        let pre_mutation_guard = self.pre_mutation_guard();
        let elevation_runner = self.elevation_runner.clone();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();
        let cancel_bg = cancel.clone();
        let events_bg = events.clone();
        let app_id_for_task = app_identifier.clone();

        let uninstall_res = tokio::task::spawn_blocking(
            move || -> Result<(CleanSummary, Vec<ConfigReference>, Option<String>), BroomieError> {
                let apps = list_installed_apps(&profile, &paths)?;
                execute_uninstall_against_apps_with_pre_mutation(
                    &profile,
                    &paths,
                    &guard,
                    Some(&pre_mutation_guard),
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
                    allow_permanent_for_elevated,
                    &credential,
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

    pub(in crate::engine) async fn cmd_scan_orphaned_app_data(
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

    pub(in crate::engine) async fn cmd_scan_app_factory_reset(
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

    pub(in crate::engine) async fn cmd_scan_forced_uninstall(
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
}

pub(super) fn is_bundle_owned_by_current_user(bundle_path: &Path, _paths: &StandardPaths) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(bundle_path) else {
            return false;
        };
        let euid = nix::unistd::geteuid().as_raw();
        if meta.uid() != euid {
            return false;
        }
        if euid != 0
            && let Some(parent) = bundle_path.parent().filter(|p| !p.as_os_str().is_empty())
            && parent.exists()
            && nix::unistd::access(
                parent,
                nix::unistd::AccessFlags::W_OK | nix::unistd::AccessFlags::X_OK,
            )
            .is_err()
        {
            return false;
        }
        for sub in ["Contents", "Contents/MacOS"] {
            let sub_path = bundle_path.join(sub);
            if let Ok(sub_meta) = std::fs::symlink_metadata(&sub_path)
                && sub_meta.uid() != euid
            {
                return false;
            }
        }
        true
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(bundle_path).is_ok()
            && !broomie_platform::sandbox::path_starts_with(bundle_path, Path::new("/Applications"))
    }
}

const BREW_CASK_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

struct BrewCaskCacheEntry {
    fetched_at: std::time::Instant,
    casks: std::collections::HashSet<String>,
}

fn brew_cask_cache() -> &'static std::sync::Mutex<Option<BrewCaskCacheEntry>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Option<BrewCaskCacheEntry>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

pub(crate) fn parse_brew_cask_list_versions(stdout: &str) -> std::collections::HashSet<String> {
    stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

fn cached_brew_casks() -> std::collections::HashSet<String> {
    if let Ok(guard) = brew_cask_cache().lock()
        && let Some(entry) = guard.as_ref()
        && entry.fetched_at.elapsed() < BREW_CASK_CACHE_TTL
    {
        return entry.casks.clone();
    }
    let args = [
        std::ffi::OsStr::new("list"),
        std::ffi::OsStr::new("--cask"),
        std::ffi::OsStr::new("--versions"),
    ];
    let casks = broomie_platform::run_command_bounded_os(
        "brew",
        &args,
        &[],
        std::time::Duration::from_secs(10),
        1024 * 1024,
    )
    .ok()
    .filter(|out| out.status.success())
    .map(|out| parse_brew_cask_list_versions(&String::from_utf8_lossy(&out.stdout)))
    .unwrap_or_default();
    if let Ok(mut guard) = brew_cask_cache().lock() {
        *guard = Some(BrewCaskCacheEntry {
            fetched_at: std::time::Instant::now(),
            casks: casks.clone(),
        });
    }
    casks
}

fn is_brew_cask(identifier: &str, install_path: Option<&Path>) -> bool {
    if let Some(path) = install_path
        && path.to_string_lossy().contains("Caskroom")
    {
        return true;
    }
    if Path::new("/opt/homebrew/Caskroom")
        .join(identifier)
        .is_dir()
        || Path::new("/usr/local/Caskroom").join(identifier).is_dir()
    {
        return true;
    }
    cached_brew_casks().contains(&identifier.trim().to_ascii_lowercase())
}

/// Builds the [`CleanItem`] preview for uninstalling `app` (including `requires_elevation`),
/// returning `None` for protected system apps or non-uninstallable entries.
pub fn app_uninstall_item_preview(
    app: &InstalledApp,
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Option<CleanItem> {
    if app.is_system_app() {
        return None;
    }
    build_app_uninstall_item(app, profile, paths)
}

#[cfg(test)]
pub(super) fn build_app_uninstall_item_for_test(
    app: &InstalledApp,
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Option<CleanItem> {
    build_app_uninstall_item(app, profile, paths)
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
            let path_str = install_path.to_string_lossy();
            let elevation = if needs_elev && !is_bundle_owned_by_current_user(install_path, paths) {
                ElevationPlan::for_command(
                    profile,
                    "rm",
                    &["-rf", path_str.as_ref()],
                    format!("Uninstall application bundle {}", app.name),
                )
            } else {
                None
            };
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
                requires_elevation: elevation,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some("Removes macOS .app bundle".to_string()),
            })
        }
        AppSource::Other => {
            let install_path = app.install_path.as_ref()?;
            if !broomie_platform::path_starts_with(install_path, &paths.home) {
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
            .is_some_and(|p| broomie_platform::path_starts_with(p, &paths.home))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_brew_cask_list_versions_extracts_cask_tokens() {
        let out = "raycast 1.85.0\nvisual-studio-code 1.95.1 1.94.0\n\n  \n";
        let casks = parse_brew_cask_list_versions(out);
        assert!(casks.contains("raycast"));
        assert!(casks.contains("visual-studio-code"));
        assert_eq!(casks.len(), 2);
    }

    #[test]
    fn is_brew_cask_does_not_treat_arbitrary_dot_app_as_cask() {
        assert!(!is_brew_cask(
            "nonexistent-local-app-xyz-999",
            Some(Path::new("/Applications/SomeNonCaskApp.app"))
        ));
        assert!(is_brew_cask(
            "raycast",
            Some(Path::new("/opt/homebrew/Caskroom/raycast/1.85.0"))
        ));
    }
}
