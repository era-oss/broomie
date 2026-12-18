use super::*;

impl RealCoreBackend {
    pub(in crate::engine) async fn cmd_scan_outdated_packages(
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

    pub(in crate::engine) async fn cmd_check_update(
        &self,
        repo: String,
        target_package: UpdatePackage,
        force: bool,
        current_version: Option<String>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let profile = self.profile.clone();
        let channel = self.read_config().update_channel;
        let effective_version = current_version
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        let cancel_bg = cancel.clone();
        let result = tokio::task::spawn_blocking(move || {
            crate::update::check_github_release_cached_for_channel_cancellable(
                &paths,
                &repo,
                &effective_version,
                &profile,
                target_package,
                channel,
                force,
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("update check join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::UpdateCheckReady(Box::new(result?))).await;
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

    pub(in crate::engine) async fn cmd_apply_update(
        &self,
        repo: String,
        target_package: UpdatePackage,
        force: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if !force {
            self.check_daemon_busy_before_apply_update().await?;
        }
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let channel = self.read_config().update_channel;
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
                let mut check = crate::update::check_github_release_cached_for_channel(
                    &paths,
                    &repo,
                    env!("CARGO_PKG_VERSION"),
                    &profile,
                    target_package,
                    channel,
                    false,
                )?;
                if !check.update_available && force {
                    check = crate::update::check_github_release_cached_for_channel(
                        &paths,
                        &repo,
                        env!("CARGO_PKG_VERSION"),
                        &profile,
                        target_package,
                        channel,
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

    pub(in crate::engine) async fn cmd_plan_universal_upgrade(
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

    pub(in crate::engine) async fn cmd_apply_universal_upgrade(
        &self,
        plan: UpgradePlan,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let storage = self.storage_arc();
        let cancel_bg = cancel.clone();
        let mut result = tokio::task::spawn_blocking(move || {
            execute_universal_upgrade_plan(&plan, dry_run, storage.as_deref(), &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("apply universal upgrade join error: {e}")))?;

        if !dry_run && result.failed > 0 {
            let mut lock_paths = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            let mut failed_names = Vec::new();
            for outcome in &result.outcomes {
                if !outcome.succeeded
                    && outcome.skipped_reason.is_none()
                    && crate::upgrade::is_upgrade_lock_error(&outcome.output_snippet)
                {
                    failed_names.push((outcome.manager.clone(), outcome.name.clone()));
                    for p in crate::upgrade::extract_locked_candidate_paths(
                        &outcome.manager,
                        &outcome.name,
                        &outcome.output_snippet,
                    ) {
                        if seen.insert(p.clone()) {
                            lock_paths.push(p);
                        }
                    }
                }
            }
            if !lock_paths.is_empty() {
                let helper_opt_in = self.read_config().helper_opt_in_enabled;
                if let Ok(report) = crate::engine::v13::inspect_locks_merged(
                    lock_paths.clone(),
                    self.inspector.clone(),
                    helper_opt_in,
                    self.read_only,
                )
                .await
                {
                    for (mgr, pkg) in failed_names {
                        result
                            .lock_diagnostics
                            .push(crate::upgrade::UpgradeLockDiagnostic {
                                manager: mgr,
                                name: pkg,
                                target_paths: lock_paths.clone(),
                                lock_report: report.clone(),
                            });
                    }
                    if !report.holders.is_empty() {
                        Self::emit(
                            &events,
                            CoreEvent::FileLocksDetectedForFailure {
                                failed_operation: "universal_upgrade".to_string(),
                                target_paths: lock_paths,
                                lock_report: Box::new(report),
                            },
                        )
                        .await;
                    }
                }
            }
        }

        Self::emit(
            &events,
            CoreEvent::UniversalUpgradeApplied(Box::new(result)),
        )
        .await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_fetch_package_release_notes(
        &self,
        manager: String,
        name: String,
        url: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let url_bg = url.clone();
        let cancel_bg = cancel.clone();
        let fetched = tokio::task::spawn_blocking(move || {
            crate::update::fetch_public_release_notes_text(&url_bg, &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("fetch release notes join error: {e}")))?;

        let (notes, error) = match fetched {
            Ok(n) => (n, None),
            Err(err) => (None, Some(err.to_string())),
        };
        Self::emit(
            &events,
            CoreEvent::PackageReleaseNotesReady {
                manager,
                name,
                url,
                notes,
                error,
            },
        )
        .await;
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
        skipped_versions: cfg.skipped_package_versions.clone(),
        include_skipped: false,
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
    for (k, v) in ov.skipped_versions {
        base.skipped_versions.insert(k, v);
    }
    base.include_skipped = base.include_skipped || ov.include_skipped;
    base
}

pub(super) fn resolve_target_binary_for_package(
    package: UpdatePackage,
) -> Result<PathBuf, BroomieError> {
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

pub(super) fn is_safe_linux_pkg_identifier(id: &str) -> bool {
    !id.is_empty() && !id.starts_with('-') && !id.contains(['\0', '\n', '\r', '/', '\\'])
}
