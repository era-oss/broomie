use super::*;

fn is_rule_truncate_item(item: &CleanItem) -> bool {
    matches!(item.method, CleanMethod::FileDelete)
        && item
            .notes
            .as_deref()
            .is_some_and(|n| n.contains("Method: Truncate"))
}

#[cfg(feature = "mutating-engine")]
pub(super) fn is_permission_denied_trash_err(err: &trash::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("don’t have permission")
        || msg.contains("don't have permission")
        || msg.contains("permission denied")
        || msg.contains("operation not permitted")
        || msg.contains("nsfilewritenopermissionerror")
        || msg.contains("access is denied")
        || msg.contains("not authorized")
        || msg.contains("eacces")
        || msg.contains("eperm")
}

#[cfg(feature = "mutating-engine")]
pub(super) fn format_trash_permission_error(err: &trash::Error) -> String {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if lower.contains("trashitematurl")
        || lower.contains("don’t have permission")
        || lower.contains("don't have permission")
        || lower.contains("nsfilewritenopermissionerror")
    {
        format!(
            "{raw} — item may require administrator privileges or macOS Full Disk Access (System Settings > Privacy & Security > Full Disk Access)"
        )
    } else {
        raw
    }
}

impl SafetyGuard {
    /// Executes cleanup across `items`, enforcing all safety guards and logging every outcome to `storage`.
    pub fn execute_clean(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_with_progress(
            items,
            mode,
            allow_active,
            inspector,
            storage,
            cancel,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_clean_with_progress(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_with_progress_and_snapshot(
            items,
            mode,
            allow_active,
            inspector,
            storage,
            cancel,
            progress_cb,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_clean_with_progress_and_staging(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
        snapshot_ref_json: Option<&str>,
        staging: StagingPolicy,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_with_session_snapshot_and_staging(
            items,
            mode,
            allow_active,
            inspector,
            storage,
            cancel,
            progress_cb,
            snapshot_ref_json,
            None,
            staging,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_clean_with_progress_and_snapshot(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
        snapshot_ref_json: Option<&str>,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_with_session_and_snapshot(
            items,
            mode,
            allow_active,
            inspector,
            storage,
            cancel,
            progress_cb,
            snapshot_ref_json,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_clean_with_session_and_snapshot(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
        snapshot_ref_json: Option<&str>,
        session_id_override: Option<&str>,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_with_session_snapshot_and_staging(
            items,
            mode,
            allow_active,
            inspector,
            storage,
            cancel,
            progress_cb,
            snapshot_ref_json,
            session_id_override,
            StagingPolicy::SyncOnly,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_clean_with_session_snapshot_and_staging(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
        snapshot_ref_json: Option<&str>,
        session_id_override: Option<&str>,
        staging: StagingPolicy,
    ) -> Result<CleanSummary, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let mut batch = CleanBatchAcc::new(items.len(), mode, &self.paths.state_dir);
        if let Some(session_id) = session_id_override {
            batch.set_session_id(session_id.to_string());
        }
        batch.set_snapshot_ref_json(snapshot_ref_json.map(str::to_string));
        let proc_snapshot = BatchProcessSnapshot::new();
        let active_swaps = load_active_linux_swapfiles();
        let mut first_safety_violation: Option<SafetyError> = None;

        if let Err(err) = self.execute_normal_items_parallel(
            items,
            mode,
            allow_active,
            inspector,
            &proc_snapshot,
            cancel,
            None,
            false,
            staging,
            &active_swaps,
            progress_cb,
            &mut batch,
            &mut first_safety_violation,
        ) {
            drop(batch.flush_audits(storage));
            return Err(err);
        }

        finalize_clean_batch(batch, first_safety_violation, storage)
    }

    /// Executes cleanup across staged Collector Basket items, always enforcing the hard safety
    /// floor while optionally allowing nested `.git` / `.env*` markers inside explicitly
    /// user-confirmed basket directories (`allow_nested_project_markers = true`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_user_basket_clean_with_progress(
        &self,
        items: &[BasketItem],
        mode: DeletionMode,
        allow_nested_project_markers: bool,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
    ) -> Result<CleanSummary, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let policy = if allow_nested_project_markers {
            DescendantExemptionPolicy {
                allow_ephemeral_git: true,
                allow_ephemeral_env: true,
                allow_package_cache_env: true,
                allow_user_confirmed_project_markers: true,
            }
        } else {
            DescendantExemptionPolicy::default()
        };

        let clean_items: Vec<CleanItem> = items.iter().map(clean_item_from_basket_item).collect();
        let mut batch = CleanBatchAcc::new(clean_items.len(), mode, &self.paths.state_dir);
        let proc_snapshot = BatchProcessSnapshot::new();
        let active_swaps = load_active_linux_swapfiles();
        let mut first_safety_violation: Option<SafetyError> = None;

        if let Err(err) = self.execute_normal_items_parallel(
            &clean_items,
            mode,
            false,
            inspector,
            &proc_snapshot,
            cancel,
            Some(policy),
            true,
            StagingPolicy::SyncOnly,
            &active_swaps,
            progress_cb,
            &mut batch,
            &mut first_safety_violation,
        ) {
            drop(batch.flush_audits(storage));
            return Err(err);
        }

        finalize_clean_batch(batch, first_safety_violation, storage)
    }

    /// Executes cleanup across a mixed batch of unprivileged and elevation-required items.
    ///
    /// Fails closed on elevated commands when `mode == DeletionMode::Trash`; callers that have
    /// obtained explicit user consent to permanently remove non-trashable elevated items must call
    /// [`Self::execute_clean_elevated_with_options`] with `allow_permanent_for_elevated = true`.
    ///
    /// When `mode != DeletionMode::DryRun` and `credential` is [`ElevationCredential::Password`],
    /// validates the password **once** before mutating any normal or elevated item so an incorrect
    /// password aborts with [`BroomieError::ElevationAuthFailed`] without leaving partial state or
    /// hammering PAM.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_clean_elevated_with_progress(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        credential: &ElevationCredential,
        runner: &dyn ElevationRunner,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_elevated_with_options(
            items,
            mode,
            allow_active,
            false,
            credential,
            runner,
            inspector,
            storage,
            cancel,
            progress_cb,
        )
    }

    /// Executes cleanup across a mixed batch of unprivileged and elevation-required items while
    /// attaching an optional serialized pre-mutation `SnapshotRef` to every audit row.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_clean_elevated_with_progress_and_snapshot(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        credential: &ElevationCredential,
        runner: &dyn ElevationRunner,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
        snapshot_ref_json: Option<&str>,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_elevated_with_options_and_snapshot(
            items,
            mode,
            allow_active,
            false,
            credential,
            runner,
            inspector,
            storage,
            cancel,
            progress_cb,
            snapshot_ref_json,
        )
    }

    /// Executes cleanup across a mixed batch of unprivileged and elevation-required items.
    ///
    /// When `allow_permanent_for_elevated` is `true`, items with `requires_elevation` are permitted
    /// to execute their irreversible elevated command even when `mode == DeletionMode::Trash`,
    /// while unprivileged items in the same batch still move safely to OS Trash. When `false`,
    /// `DeletionMode::Trash` refuses elevated items fail-closed.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_clean_elevated_with_options(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        allow_permanent_for_elevated: bool,
        credential: &ElevationCredential,
        runner: &dyn ElevationRunner,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_elevated_with_options_and_snapshot(
            items,
            mode,
            allow_active,
            allow_permanent_for_elevated,
            credential,
            runner,
            inspector,
            storage,
            cancel,
            progress_cb,
            None,
        )
    }

    /// Variant of [`Self::execute_clean_elevated_with_options`] that records an optional serialized
    /// pre-mutation `SnapshotRef` alongside each emitted SQLite audit log row.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_clean_elevated_with_options_and_snapshot(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        allow_permanent_for_elevated: bool,
        credential: &ElevationCredential,
        runner: &dyn ElevationRunner,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
        snapshot_ref_json: Option<&str>,
    ) -> Result<CleanSummary, BroomieError> {
        self.execute_clean_elevated_with_guard(
            items,
            mode,
            allow_active,
            allow_permanent_for_elevated,
            credential,
            runner,
            inspector,
            storage,
            cancel,
            progress_cb,
            snapshot_ref_json,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_clean_elevated_with_guard(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        allow_permanent_for_elevated: bool,
        credential: &ElevationCredential,
        runner: &dyn ElevationRunner,
        inspector: &dyn ProcessInspector,
        storage: Option<&StorageDb>,
        cancel: &CancellationToken,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
        snapshot_ref_json: Option<&str>,
        pre_mutation_guard: Option<&crate::pre_mutation::PreMutationGuard>,
    ) -> Result<CleanSummary, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let has_elevated_items = self.privilege == PrivilegeLevel::User
            && items.iter().any(|item| item.requires_elevation.is_some());
        let will_execute_elevated = mode != DeletionMode::DryRun
            && (mode != DeletionMode::Trash || allow_permanent_for_elevated)
            && has_elevated_items;

        if will_execute_elevated && let ElevationCredential::Password(pwd) = credential {
            if pwd.expose().contains(['\0', '\n', '\r']) {
                return Err(BroomieError::ElevationAuthFailed(
                    "password cannot contain NUL or newline characters".to_string(),
                ));
            }
            if pwd.is_empty() {
                if !runner.has_cached_or_nopasswd_sudo() {
                    // Fail cleanly without invoking `sudo -S -k` so TOCTOU ticket expiry never
                    // triggers a failed PAM password attempt (e.g. `pam_faillock`).
                    return Err(BroomieError::ElevationAuthFailed(
                        "sudo passwordless session is not active; password required".to_string(),
                    ));
                }
            } else {
                let is_cancelled = || cancel.is_cancelled();
                match runner.validate_password(pwd, ELEVATION_VALIDATE_TIMEOUT, &is_cancelled) {
                    ElevationExecOutcome::Succeeded => {}
                    ElevationExecOutcome::AuthFailed(msg) => {
                        return Err(BroomieError::ElevationAuthFailed(msg));
                    }
                    ElevationExecOutcome::Failed(msg) => {
                        return if cancel.is_cancelled() {
                            Err(BroomieError::Cancelled)
                        } else {
                            Err(BroomieError::Other(msg))
                        };
                    }
                }
            }
        }

        let effective_snapshot_json: Option<String> = match (snapshot_ref_json, pre_mutation_guard)
        {
            (Some(s), _) => Some(s.to_string()),
            (None, Some(pm_guard)) => {
                let plan = crate::pre_mutation::PreMutationPlan::for_clean_items(items, mode);
                pm_guard.protect(&plan)?.snapshot_ref_json
            }
            (None, None) => None,
        };

        let mut batch = CleanBatchAcc::new(items.len(), mode, &self.paths.state_dir);
        batch.set_snapshot_ref_json(effective_snapshot_json);
        let proc_snapshot = BatchProcessSnapshot::new();
        let mut first_safety_violation: Option<SafetyError> = None;
        let total = items.len();

        if !has_elevated_items {
            let active_swaps = load_active_linux_swapfiles();
            if let Err(err) = self.execute_normal_items_parallel(
                items,
                mode,
                allow_active,
                inspector,
                &proc_snapshot,
                cancel,
                None,
                false,
                StagingPolicy::SyncOnly,
                &active_swaps,
                progress_cb,
                &mut batch,
                &mut first_safety_violation,
            ) {
                drop(batch.flush_audits(storage));
                return Err(err);
            }
            return finalize_clean_batch(batch, first_safety_violation, storage);
        }

        let _whitelist_scope = self.whitelist_scope();

        for (idx, item) in items.iter().enumerate() {
            if cancel.is_cancelled() {
                drop(batch.flush_audits(storage));
                return Err(BroomieError::Cancelled);
            }

            if let Some(plan) = &item.requires_elevation
                && self.privilege == PrivilegeLevel::User
            {
                if let Some(err_msg) =
                    self.active_skip_reason(item, inspector, allow_active, &proc_snapshot)
                {
                    batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
                    batch.push_skipped(item, err_msg);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                let elev_mode_label = if mode == DeletionMode::DryRun {
                    "DryRun"
                } else {
                    "Elevated"
                };

                let needs_path_validation = matches!(
                    item.method,
                    CleanMethod::FileDelete
                        | CleanMethod::CloudDehydrate
                        | CleanMethod::SqliteVacuum
                        | CleanMethod::SqliteDomainPrune { .. }
                );
                let is_destructive_cli_file_cmd = matches!(
                    &item.method,
                    CleanMethod::CliCommand { program, .. } if is_destructive_file_program(program)
                );
                if (needs_path_validation || is_destructive_cli_file_cmd)
                    && let Err(err) = self.validate_path(&item.path, item.allowed_root.as_deref())
                {
                    if is_not_found_safety_error(&err) {
                        batch.push_audit(
                            item,
                            mode,
                            "Skipped",
                            Some(VANISHED_SKIP_REASON.to_string()),
                        );
                        batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                        if let Some(cb) = progress_cb {
                            cb(idx + 1, total, batch.freed_bytes);
                        }
                        continue;
                    }
                    if matches!(
                        err,
                        SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
                    ) {
                        record_safety_violation(
                            item,
                            elev_mode_label,
                            err,
                            &mut batch,
                            &mut first_safety_violation,
                        );
                    } else {
                        let err_msg = format_safety_error_for_outcome(&err);
                        log_safety_io_failure(item, elev_mode_label, &err);
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            elev_mode_label,
                            "Failed",
                            Some(err_msg.clone()),
                        );
                        batch.push_failed(item, err_msg);
                    }
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                // CORE-08: Validate descendants of elevated directory targets before running
                // privileged removal (`rm -rf` / elevated `FileDelete`), rejecting nested `.git`,
                // `.env`, active swapfiles, cross-mount boundaries, and whitelisted paths.
                if matches!(item.method, CleanMethod::FileDelete) || is_destructive_cli_file_cmd {
                    let clean_target = normalize_leaf_target(&item.path);
                    if let Ok(meta) = std::fs::symlink_metadata(&clean_target)
                        && !is_link_like(&meta)
                        && meta.file_type().is_dir()
                    {
                        let active_swaps = load_active_linux_swapfiles();
                        let policy = self.descendant_policy_for_automated_root(&item.path);
                        let dir_check = if is_mountpoint_boundary(&clean_target, &meta) {
                            Err(SafetyError::ProtectedPath {
                                path: item.path.clone(),
                                reason: "target is an active filesystem mountpoint".to_string(),
                            })
                        } else {
                            self.validate_dir_descendants_safe(
                                &clean_target,
                                policy,
                                Some(&clean_target),
                                &active_swaps,
                            )
                        };
                        if let Err(err) = dir_check {
                            if is_not_found_safety_error(&err) {
                                batch.push_audit(
                                    item,
                                    mode,
                                    "Skipped",
                                    Some(VANISHED_SKIP_REASON.to_string()),
                                );
                                batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                            } else if matches!(
                                err,
                                SafetyError::ProtectedPath { .. }
                                    | SafetyError::SymlinkEscape { .. }
                            ) {
                                record_safety_violation(
                                    item,
                                    elev_mode_label,
                                    err,
                                    &mut batch,
                                    &mut first_safety_violation,
                                );
                            } else {
                                let err_msg = format_safety_error_for_outcome(&err);
                                log_safety_io_failure(item, elev_mode_label, &err);
                                batch.push_audit_with_mode_label(
                                    item,
                                    item.size_bytes,
                                    elev_mode_label,
                                    "Failed",
                                    Some(err_msg.clone()),
                                );
                                batch.push_failed(item, err_msg);
                            }
                            if let Some(cb) = progress_cb {
                                cb(idx + 1, total, batch.freed_bytes);
                            }
                            continue;
                        }
                    }
                }

                if matches!(
                    item.method,
                    CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. }
                ) && let Err(err) = self.check_sqlite_wal_in_use(&item.path, allow_active)
                {
                    let err_msg = err.to_string();
                    batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
                    batch.push_skipped(item, err_msg);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                if is_rule_truncate_item(item) {
                    let err_msg =
                        "Rule v2 Truncate items cannot execute via elevated destructive deletion"
                            .to_string();
                    batch.push_audit_with_mode_label(
                        item,
                        item.size_bytes,
                        elev_mode_label,
                        "Failed",
                        Some(err_msg.clone()),
                    );
                    batch.push_failed(item, err_msg);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }
                if let Err(err) = self.validate_elevated_plan(item, plan) {
                    if matches!(
                        err,
                        SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
                    ) {
                        record_safety_violation(
                            item,
                            elev_mode_label,
                            err,
                            &mut batch,
                            &mut first_safety_violation,
                        );
                    } else {
                        let err_msg = format_safety_error_for_outcome(&err);
                        log_safety_io_failure(item, elev_mode_label, &err);
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            elev_mode_label,
                            "Failed",
                            Some(err_msg.clone()),
                        );
                        batch.push_failed(item, err_msg);
                    }
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                if mode == DeletionMode::DryRun {
                    batch.push_audit(item, mode, "DryRun", None);
                    batch.push_succeeded(item, "DryRun".to_string(), item.size_bytes);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                if mode == DeletionMode::Trash && !allow_permanent_for_elevated {
                    let msg = "Refused elevated destructive command in Trash mode; elevated system items cannot move to OS Trash — re-run with Permanent or Shred deletion mode (or confirm permanent elevated removal)".to_string();
                    tracing::warn!(
                        item_id = %item.id,
                        cleaner = %item.cleaner_id,
                        path = %item.path.display(),
                        error_code = crate::diagnostics::ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE,
                        "{msg}"
                    );
                    batch.push_audit_with_mode_label(
                        item,
                        item.size_bytes,
                        "Elevated",
                        "Failed",
                        Some(msg.clone()),
                    );
                    batch.push_failed(item, msg);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }

                let is_cancelled = || cancel.is_cancelled();
                match runner.execute(plan, credential, ELEVATION_TIMEOUT, &is_cancelled) {
                    ElevationExecOutcome::Succeeded => {
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            "Elevated",
                            "Deleted",
                            None,
                        );
                        batch.push_succeeded(item, "Deleted".to_string(), item.size_bytes);
                    }
                    ElevationExecOutcome::AuthFailed(msg) => {
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            "Elevated",
                            "Failed",
                            Some(msg.clone()),
                        );
                        drop(batch.flush_audits(storage));
                        return Err(BroomieError::ElevationAuthFailed(msg));
                    }
                    ElevationExecOutcome::Failed(msg) => {
                        if cancel.is_cancelled() {
                            drop(batch.flush_audits(storage));
                            return Err(BroomieError::Cancelled);
                        }
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            "Elevated",
                            "Failed",
                            Some(msg.clone()),
                        );
                        batch.push_failed(item, msg);
                    }
                }

                if let Some(cb) = progress_cb {
                    cb(idx + 1, total, batch.freed_bytes);
                }
                continue;
            }

            if let Err(err) = self.execute_normal_item(
                item,
                mode,
                allow_active,
                inspector,
                &proc_snapshot,
                cancel,
                &mut batch,
                &mut first_safety_violation,
            ) {
                drop(batch.flush_audits(storage));
                return Err(err);
            }

            if let Some(cb) = progress_cb {
                cb(idx + 1, total, batch.freed_bytes);
            }
        }

        finalize_clean_batch(batch, first_safety_violation, storage)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_normal_items_parallel(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        proc_snapshot: &BatchProcessSnapshot,
        cancel: &CancellationToken,
        explicit_policy: Option<DescendantExemptionPolicy>,
        enforce_basket_hard_floor: bool,
        staging: StagingPolicy,
        active_swaps: &HashSet<PathBuf>,
        progress_cb: Option<&dyn Fn(usize, usize, u64)>,
        batch: &mut CleanBatchAcc,
        first_safety_violation: &mut Option<SafetyError>,
    ) -> Result<(), BroomieError> {
        use rayon::prelude::*;

        let whitelist_arc = self.whitelist_snapshot_arc();
        let _root_wl = self.whitelist_scope_with_arc(std::sync::Arc::clone(&whitelist_arc));
        let total = items.len();

        let can_parallel = items.len() >= 2
            && !IN_SAFETY_CLEAN_POOL.with(|c| c.get())
            && shared_safety_clean_pool().is_some();

        if !can_parallel {
            for (idx, item) in items.iter().enumerate() {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                if explicit_policy.is_none()
                    && item.requires_elevation.is_some()
                    && self.privilege == PrivilegeLevel::User
                {
                    let err_msg = "Requires elevation".to_string();
                    batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
                    batch.push_skipped(item, err_msg);
                    if let Some(cb) = progress_cb {
                        cb(idx + 1, total, batch.freed_bytes);
                    }
                    continue;
                }
                let policy = explicit_policy
                    .unwrap_or_else(|| self.descendant_policy_for_automated_root(&item.path));
                let item_staging = if mode == DeletionMode::Permanent {
                    match staging {
                        StagingPolicy::AsyncIfEligible { .. } => StagingPolicy::AsyncIfEligible {
                            item_bytes_hint: item.size_bytes,
                        },
                        StagingPolicy::SyncOnly => StagingPolicy::SyncOnly,
                    }
                } else {
                    StagingPolicy::SyncOnly
                };
                self.execute_normal_item_with_policy(
                    item,
                    mode,
                    allow_active,
                    inspector,
                    proc_snapshot,
                    cancel,
                    policy,
                    enforce_basket_hard_floor,
                    item_staging,
                    None,
                    active_swaps,
                    batch,
                    first_safety_violation,
                )?;
                if let Some(cb) = progress_cb {
                    cb(idx + 1, total, batch.freed_bytes);
                }
            }
            return Ok(());
        }

        let cli_lock = std::sync::Mutex::new(());
        let run_one =
            |item: &CleanItem| -> Result<(CleanBatchAcc, Option<SafetyError>), BroomieError> {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                let _wl = self.whitelist_scope_with_arc(std::sync::Arc::clone(&whitelist_arc));
                let mut slot_batch = CleanBatchAcc {
                    session_id: batch.session_id.clone(),
                    mode: batch.mode,
                    operations_log_path: batch.operations_log_path.clone(),
                    freed_bytes: 0,
                    succeeded_count: 0,
                    failed_count: 0,
                    skipped_count: 0,
                    outcomes: Vec::with_capacity(1),
                    pending_audits: Vec::with_capacity(1),
                    snapshot_ref_json: batch.snapshot_ref_json.clone(),
                };
                if explicit_policy.is_none()
                    && item.requires_elevation.is_some()
                    && self.privilege == PrivilegeLevel::User
                {
                    let err_msg = "Requires elevation".to_string();
                    slot_batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
                    slot_batch.push_skipped(item, err_msg);
                    return Ok((slot_batch, None));
                }
                let policy = explicit_policy
                    .unwrap_or_else(|| self.descendant_policy_for_automated_root(&item.path));
                let item_staging = if mode == DeletionMode::Permanent {
                    match staging {
                        StagingPolicy::AsyncIfEligible { .. } => StagingPolicy::AsyncIfEligible {
                            item_bytes_hint: item.size_bytes,
                        },
                        StagingPolicy::SyncOnly => StagingPolicy::SyncOnly,
                    }
                } else {
                    StagingPolicy::SyncOnly
                };
                let mut slot_violation: Option<SafetyError> = None;
                self.execute_normal_item_with_policy(
                    item,
                    mode,
                    allow_active,
                    inspector,
                    proc_snapshot,
                    cancel,
                    policy,
                    enforce_basket_hard_floor,
                    item_staging,
                    Some(&cli_lock),
                    active_swaps,
                    &mut slot_batch,
                    &mut slot_violation,
                )?;
                Ok((slot_batch, slot_violation))
            };

        let mut slots: Vec<Result<(CleanBatchAcc, Option<SafetyError>), BroomieError>> = Vec::new();
        if let Some(pool) = shared_safety_clean_pool() {
            if let Some(cb) = progress_cb {
                let (tx, rx) = std::sync::mpsc::channel::<u64>();
                std::thread::scope(|thread_scope| {
                    let slots_ref = &mut slots;
                    let run_one_ref = &run_one;
                    thread_scope.spawn(move || {
                        let tx_worker = tx;
                        let collected: Vec<_> = pool.install(|| {
                            items
                                .par_iter()
                                .map(|item| {
                                    let res = run_one_ref(item);
                                    let delta_freed =
                                        res.as_ref().map(|(slot, _)| slot.freed_bytes).unwrap_or(0);
                                    let _ = tx_worker.send(delta_freed).ok();
                                    res
                                })
                                .collect()
                        });
                        *slots_ref = collected;
                    });
                    let mut completed = 0usize;
                    let mut freed_so_far = batch.freed_bytes;
                    while let Ok(delta_freed) = rx.recv() {
                        completed += 1;
                        freed_so_far = freed_so_far.saturating_add(delta_freed);
                        cb(completed, total, freed_so_far);
                    }
                });
            } else {
                slots = pool.install(|| items.par_iter().map(run_one).collect());
            }
        }

        for slot_res in slots {
            match slot_res {
                Ok((slot, slot_violation)) => {
                    batch.freed_bytes = batch.freed_bytes.saturating_add(slot.freed_bytes);
                    batch.succeeded_count += slot.succeeded_count;
                    batch.failed_count += slot.failed_count;
                    batch.skipped_count += slot.skipped_count;
                    batch.outcomes.extend(slot.outcomes);
                    batch.pending_audits.extend(slot.pending_audits);
                    if first_safety_violation.is_none()
                        && let Some(err) = slot_violation
                    {
                        *first_safety_violation = Some(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_normal_item(
        &self,
        item: &CleanItem,
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        proc_snapshot: &BatchProcessSnapshot,
        cancel: &CancellationToken,
        batch: &mut CleanBatchAcc,
        first_safety_violation: &mut Option<SafetyError>,
    ) -> Result<(), BroomieError> {
        let active_swaps = load_active_linux_swapfiles();
        let policy = self.descendant_policy_for_automated_root(&item.path);
        self.execute_normal_item_with_policy(
            item,
            mode,
            allow_active,
            inspector,
            proc_snapshot,
            cancel,
            policy,
            false,
            StagingPolicy::SyncOnly,
            None,
            &active_swaps,
            batch,
            first_safety_violation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_normal_item_with_policy(
        &self,
        item: &CleanItem,
        mode: DeletionMode,
        allow_active: bool,
        inspector: &dyn ProcessInspector,
        proc_snapshot: &BatchProcessSnapshot,
        cancel: &CancellationToken,
        policy: DescendantExemptionPolicy,
        enforce_basket_hard_floor: bool,
        staging: StagingPolicy,
        cli_lock: Option<&std::sync::Mutex<()>>,
        active_swaps: &HashSet<PathBuf>,
        batch: &mut CleanBatchAcc,
        first_safety_violation: &mut Option<SafetyError>,
    ) -> Result<(), BroomieError> {
        if let Some(err_msg) = self.active_skip_reason(item, inspector, allow_active, proc_snapshot)
        {
            batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
            batch.push_skipped(item, err_msg);
            return Ok(());
        }

        let needs_path_validation = matches!(
            item.method,
            CleanMethod::FileDelete
                | CleanMethod::CloudDehydrate
                | CleanMethod::SqliteVacuum
                | CleanMethod::SqliteDomainPrune { .. }
        );
        if enforce_basket_hard_floor
            && needs_path_validation
            && let Err(err) = self.validate_basket_hard_floor_with_swaps(&item.path, active_swaps)
        {
            if is_not_found_safety_error(&err) {
                batch.push_audit(
                    item,
                    mode,
                    "Skipped",
                    Some(VANISHED_SKIP_REASON.to_string()),
                );
                batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                return Ok(());
            }
            if matches!(
                err,
                SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
            ) {
                record_safety_violation(
                    item,
                    deletion_mode_str(mode),
                    err,
                    batch,
                    first_safety_violation,
                );
                return Ok(());
            }
            let err_msg = format_safety_error_for_outcome(&err);
            log_safety_io_failure(item, deletion_mode_str(mode), &err);
            batch.push_audit(item, mode, "Failed", Some(err_msg.clone()));
            batch.push_failed(item, err_msg);
            return Ok(());
        }
        if needs_path_validation
            && let Err(err) = self.validate_path_with_swaps(
                &item.path,
                item.allowed_root.as_deref(),
                active_swaps,
            )
        {
            if is_not_found_safety_error(&err) {
                batch.push_audit(
                    item,
                    mode,
                    "Skipped",
                    Some(VANISHED_SKIP_REASON.to_string()),
                );
                batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                return Ok(());
            }
            if matches!(
                err,
                SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
            ) {
                record_safety_violation(
                    item,
                    deletion_mode_str(mode),
                    err,
                    batch,
                    first_safety_violation,
                );
                return Ok(());
            }
            let err_msg = format_safety_error_for_outcome(&err);
            log_safety_io_failure(item, deletion_mode_str(mode), &err);
            batch.push_audit(item, mode, "Failed", Some(err_msg.clone()));
            batch.push_failed(item, err_msg);
            return Ok(());
        }

        let is_cloud_placeholder = matches!(item.method, CleanMethod::FileDelete)
            && self.is_cloud_placeholder_path(&item.path);
        if is_cloud_placeholder && !enforce_basket_hard_floor {
            let msg = "Cloud-only dataless placeholder skipped (0 local bytes)".to_string();
            batch.push_audit(item, mode, "Skipped", Some(msg.clone()));
            batch.push_skipped(item, msg);
            return Ok(());
        }
        let reported_freed = if is_cloud_placeholder {
            0
        } else {
            item.size_bytes
        };

        if matches!(item.method, CleanMethod::CloudDehydrate)
            && let Err(err) =
                self.validate_cloud_dehydrate_target(&item.path, item.allowed_root.as_deref())
        {
            if matches!(
                err,
                SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }
            ) {
                record_safety_violation(
                    item,
                    deletion_mode_str(mode),
                    err,
                    batch,
                    first_safety_violation,
                );
                return Ok(());
            }
            let err_msg = format_safety_error_for_outcome(&err);
            log_safety_io_failure(item, deletion_mode_str(mode), &err);
            batch.push_audit(item, mode, "Failed", Some(err_msg.clone()));
            batch.push_failed(item, err_msg);
            return Ok(());
        }

        if matches!(
            item.method,
            CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. }
        ) && let Err(err) = self.check_sqlite_wal_in_use(&item.path, allow_active)
        {
            let err_msg = err.to_string();
            batch.push_audit(item, mode, "Skipped", Some(err_msg.clone()));
            batch.push_skipped(item, err_msg);
            return Ok(());
        }

        if mode == DeletionMode::DryRun {
            batch.push_audit_with_size(item, reported_freed, mode, "DryRun", None);
            batch.push_succeeded(item, "DryRun".to_string(), reported_freed);
            return Ok(());
        }

        let mut cli_fallback_context: Option<String> = None;
        let exec_result: Result<(String, u64), BroomieError> = match &item.method {
            CleanMethod::FileDelete if is_rule_truncate_item(item) => {
                match broomie_cleaners::execute_safe_truncate(&item.path) {
                    Ok(reclaimed) => Ok(("Truncated".to_string(), reclaimed)),
                    Err(broomie_cleaners::CleanerError::Io(ref io_err))
                        if io_err.kind() == std::io::ErrorKind::NotFound =>
                    {
                        batch.push_audit(
                            item,
                            mode,
                            "Skipped",
                            Some(VANISHED_SKIP_REASON.to_string()),
                        );
                        batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                        return Ok(());
                    }
                    Err(err) => Err(BroomieError::Other(
                        SafetyError::InvalidPath {
                            path: item.path.clone(),
                            reason: err.to_string(),
                        }
                        .to_string(),
                    )),
                }
            }
            CleanMethod::FileDelete => {
                let file_res = match mode {
                    DeletionMode::Trash => self
                        .safe_trash_target_with_policy_inner(
                            &item.path,
                            item.allowed_root.as_deref(),
                            policy,
                            active_swaps,
                            true,
                        )
                        .map(|()| ("Trashed".to_string(), reported_freed)),
                    DeletionMode::Permanent => self
                        .safe_remove_target_with_policy_and_cancel(
                            &item.path,
                            item.allowed_root.as_deref(),
                            false,
                            policy,
                            active_swaps,
                            true,
                            staging,
                            cancel,
                        )
                        .map(|()| ("Deleted".to_string(), reported_freed)),
                    DeletionMode::Shred => self
                        .safe_remove_target_with_policy_and_cancel(
                            &item.path,
                            item.allowed_root.as_deref(),
                            true,
                            policy,
                            active_swaps,
                            true,
                            StagingPolicy::SyncOnly,
                            cancel,
                        )
                        .map(|()| ("Deleted".to_string(), reported_freed)),
                    DeletionMode::DryRun => unreachable!("handled above"),
                };
                match file_res {
                    Ok(ok) => Ok(ok),
                    Err(err) if is_not_found_safety_error(&err) => {
                        batch.push_audit(
                            item,
                            mode,
                            "Skipped",
                            Some(VANISHED_SKIP_REASON.to_string()),
                        );
                        batch.push_skipped(item, VANISHED_SKIP_REASON.to_string());
                        return Ok(());
                    }
                    Err(err) if is_directory_not_empty_safety_error(&err) => {
                        tracing::debug!(
                            item_id = %item.id,
                            cleaner = %item.cleaner_id,
                            path = %item.path.display(),
                            mode = deletion_mode_str(mode),
                            %err,
                            "clean target actively modified during deletion; skipping"
                        );
                        batch.push_audit(
                            item,
                            mode,
                            "Skipped",
                            Some(ACTIVE_MODIFICATION_SKIP_REASON.to_string()),
                        );
                        batch.push_skipped(item, ACTIVE_MODIFICATION_SKIP_REASON.to_string());
                        return Ok(());
                    }
                    Err(err) => Err(safety_to_broomie(err)),
                }
            }
            CleanMethod::CliCommand { program, args } => {
                match validate_cli_command(self, item, program, args) {
                    Ok(()) => {
                        let _cli_guard = cli_lock
                            .map(|m| m.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
                        match execute_cli_command_measured(
                            program,
                            args,
                            &item.path,
                            item.size_bytes,
                            cancel,
                        ) {
                            Ok(freed) => Ok(("Deleted".to_string(), freed)),
                            Err(BroomieError::Cancelled) => Err(BroomieError::Cancelled),
                            Err(err) => {
                                let mut retry_outcome: Option<Result<(String, u64), BroomieError>> =
                                    None;
                                let mut retry_failure: Option<(PathBuf, BroomieError)> = None;

                                if is_mise_unconfigured_shim_error(program, &err)
                                    && let Some(resolved) =
                                        self.resolve_mise_installed_binary(program)
                                    && let Some(resolved_exe_str) = resolved.exe.to_str()
                                {
                                    match execute_cli_command_measured_with_prepend_path(
                                        resolved_exe_str,
                                        args,
                                        &item.path,
                                        item.size_bytes,
                                        resolved.bin_dir.as_deref(),
                                        cancel,
                                    ) {
                                        Ok(freed) => {
                                            tracing::info!(
                                                item_id = %item.id,
                                                cleaner = %item.cleaner_id,
                                                program,
                                                resolved_binary = %resolved.exe.display(),
                                                path = %item.path.display(),
                                                freed_bytes = freed,
                                                "CLI command hit unconfigured mise shim; succeeded using installed mise binary"
                                            );
                                            retry_outcome =
                                                Some(Ok(("Deleted".to_string(), freed)));
                                        }
                                        Err(BroomieError::Cancelled) => {
                                            retry_outcome = Some(Err(BroomieError::Cancelled));
                                        }
                                        Err(retry_err) => {
                                            tracing::warn!(
                                                item_id = %item.id,
                                                cleaner = %item.cleaner_id,
                                                program,
                                                resolved_binary = %resolved.exe.display(),
                                                path = %item.path.display(),
                                                reason = %retry_err,
                                                "installed mise binary retry failed after unconfigured shim error"
                                            );
                                            retry_failure = Some((resolved.exe, retry_err));
                                        }
                                    }
                                }

                                if let Some(outcome) = retry_outcome {
                                    outcome
                                } else if is_cli_tool_unavailable(&err)
                                    && cli_command_supports_safe_dir_fallback(item, program, args)
                                {
                                    tracing::info!(
                                        item_id = %item.id,
                                        cleaner = %item.cleaner_id,
                                        program,
                                        path = %item.path.display(),
                                        reason = %err,
                                        "CLI tool unavailable or unconfigured shim; falling back to SafetyGuard direct cleanup"
                                    );
                                    match self.execute_cli_safe_dir_fallback(
                                        item,
                                        mode,
                                        policy,
                                        enforce_basket_hard_floor,
                                        active_swaps,
                                        cancel,
                                    ) {
                                        Ok(CliFallbackOutcome::Cleaned {
                                            outcome_label,
                                            freed_bytes,
                                        }) => Ok((outcome_label, freed_bytes)),
                                        Ok(CliFallbackOutcome::Skipped { reason }) => {
                                            batch.push_audit(
                                                item,
                                                mode,
                                                "Skipped",
                                                Some(reason.clone()),
                                            );
                                            batch.push_skipped(item, reason);
                                            return Ok(());
                                        }
                                        Err(BroomieError::Cancelled) => {
                                            Err(BroomieError::Cancelled)
                                        }
                                        Err(fallback_err) => {
                                            let context = format_cli_fallback_context(
                                                program,
                                                &err,
                                                retry_failure.as_ref(),
                                            );
                                            let (enriched, extra_ctx) =
                                                enrich_cli_fallback_error(fallback_err, &context);
                                            cli_fallback_context = extra_ctx;
                                            Err(enriched)
                                        }
                                    }
                                } else if let Some((_, retry_err)) = retry_failure {
                                    Err(sanitize_cli_shim_error(program, retry_err))
                                } else {
                                    Err(sanitize_cli_shim_error(program, err))
                                }
                            }
                        }
                    }
                    Err(err) => Err(err),
                }
            }
            CleanMethod::SqliteVacuum => execute_sqlite_vacuum(&item.path)
                .map(|reclaimed| ("Deleted".to_string(), reclaimed))
                .map_err(|e| {
                    BroomieError::Other(
                        SafetyError::InvalidPath {
                            path: item.path.clone(),
                            reason: e.to_string(),
                        }
                        .to_string(),
                    )
                }),
            CleanMethod::SqliteDomainPrune {
                tables,
                whitelist_domains,
            } => execute_sqlite_domain_prune(&item.path, tables, whitelist_domains)
                .map(|reclaimed| ("Deleted".to_string(), reclaimed))
                .map_err(|e| {
                    BroomieError::Other(
                        SafetyError::InvalidPath {
                            path: item.path.clone(),
                            reason: e.to_string(),
                        }
                        .to_string(),
                    )
                }),
            CleanMethod::CloudDehydrate => broomie_platform::dehydrate_cloud_file(&item.path)
                .map(|outcome| {
                    let label = if outcome.already_dataless {
                        "AlreadyDataless"
                    } else {
                        "Dehydrated"
                    };
                    (label.to_string(), outcome.freed_bytes)
                })
                .map_err(BroomieError::Platform),
            CleanMethod::NativeRecycleBin => {
                execute_native_recycle_bin(&item.path, item.size_bytes)
            }
        };

        let audit_mode_label = if is_rule_truncate_item(item) {
            "truncate"
        } else if matches!(item.method, CleanMethod::CloudDehydrate) {
            "cloud_dehydrate"
        } else if matches!(item.method, CleanMethod::NativeRecycleBin) {
            "native_recycle_bin"
        } else {
            deletion_mode_str(mode)
        };

        match exec_result {
            Ok((outcome_label, item_freed)) => {
                batch.push_audit_with_mode_label(
                    item,
                    item_freed,
                    audit_mode_label,
                    &outcome_label,
                    None,
                );
                batch.push_succeeded(item, outcome_label, item_freed);
            }
            Err(BroomieError::Cancelled) => {
                return Err(BroomieError::Cancelled);
            }
            Err(BroomieError::SafetyViolation(err)) => {
                if let Some(extra_ctx) = cli_fallback_context {
                    let err_msg = format!("safety violation: {err}; {extra_ctx}");
                    batch.push_audit_with_mode_label(
                        item,
                        item.size_bytes,
                        audit_mode_label,
                        "Failed",
                        Some(err_msg.clone()),
                    );
                    batch.push_failed(item, err_msg);
                    if first_safety_violation.is_none() {
                        *first_safety_violation = Some(err);
                    }
                } else {
                    record_safety_violation(
                        item,
                        audit_mode_label,
                        err,
                        batch,
                        first_safety_violation,
                    );
                }
            }
            Err(err) => {
                if let BroomieError::Io(ref io_err) = err {
                    if is_directory_not_empty_io_err(io_err) {
                        tracing::debug!(
                            item_id = %item.id,
                            cleaner = %item.cleaner_id,
                            path = %item.path.display(),
                            mode = audit_mode_label,
                            %io_err,
                            "clean target actively modified during deletion; skipping"
                        );
                        batch.push_audit_with_mode_label(
                            item,
                            item.size_bytes,
                            audit_mode_label,
                            "Skipped",
                            Some(ACTIVE_MODIFICATION_SKIP_REASON.to_string()),
                        );
                        batch.push_skipped(item, ACTIVE_MODIFICATION_SKIP_REASON.to_string());
                        return Ok(());
                    }
                    tracing::warn!(
                        item_id = %item.id,
                        cleaner = %item.cleaner_id,
                        path = %item.path.display(),
                        mode = audit_mode_label,
                        io_kind = ?io_err.kind(),
                        os_errno = io_err.raw_os_error(),
                        error_code = safety_io_error_code(io_err),
                        %io_err,
                        "clean item I/O failure"
                    );
                }
                let err_msg = err.to_string();
                batch.push_audit_with_mode_label(
                    item,
                    item.size_bytes,
                    audit_mode_label,
                    "Failed",
                    Some(err_msg.clone()),
                );
                batch.push_failed(item, err_msg);
            }
        }

        Ok(())
    }

    pub(super) fn safe_trash_target_with_policy_inner(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        skip_top_validation: bool,
    ) -> Result<(), SafetyError> {
        let _whitelist_scope = self.whitelist_scope();
        if !skip_top_validation {
            self.validate_path_with_swaps(target, allowed_root, active_swaps)?;
        }
        let clean_target = normalize_leaf_target(target);
        let meta = std::fs::symlink_metadata(&clean_target).map_err(|source| SafetyError::Io {
            path: target.to_path_buf(),
            source,
        })?;
        let is_real_dir = !is_link_like(&meta) && meta.file_type().is_dir();
        if is_active_swapfile(&clean_target, active_swaps)
            || (is_real_dir && contains_active_swapfile(&clean_target, active_swaps))
        {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is or contains an active swapfile".to_string(),
            });
        }
        if broomie_platform::is_read_only_filesystem(&clean_target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        if is_real_dir {
            if is_mountpoint_boundary(&clean_target, &meta) {
                return Err(SafetyError::ProtectedPath {
                    path: target.to_path_buf(),
                    reason: "target is an active filesystem mountpoint".to_string(),
                });
            }
            #[cfg(unix)]
            self.validate_and_relax_readonly_for_trash_unix(
                target,
                &clean_target,
                allowed_root,
                policy,
                active_swaps,
                &meta,
            )?;
            #[cfg(not(unix))]
            {
                let has_readonly = self.validate_dir_descendants_safe_fallback_with_hint(
                    &clean_target,
                    policy,
                    Some(&clean_target),
                    active_swaps,
                )?;
                if has_readonly || meta.permissions().readonly() {
                    relax_readonly_validated_tree_fallback(&clean_target)?;
                }
            }
        } else if !is_link_like(&meta) && meta.file_type().is_file() {
            #[cfg(unix)]
            self.relax_readonly_regular_file_for_trash_unix(
                target,
                &clean_target,
                allowed_root,
                active_swaps,
                &meta,
            )?;
            #[cfg(not(unix))]
            if meta.permissions().readonly() {
                let _ = clear_readonly_if_non_symlink(&clean_target);
            }
        }
        #[cfg(feature = "mutating-engine")]
        {
            trash_path_platform_safe(target).map_err(|e| {
                if let Err(io_err) = std::fs::symlink_metadata(&clean_target)
                    && is_not_found_io_err(&io_err)
                {
                    return SafetyError::Io {
                        path: target.to_path_buf(),
                        source: io_err,
                    };
                }
                if is_directory_not_empty_trash_err(&e) {
                    return SafetyError::Io {
                        path: target.to_path_buf(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::DirectoryNotEmpty,
                            e.to_string(),
                        ),
                    };
                }
                if is_permission_denied_trash_err(&e) {
                    return SafetyError::Io {
                        path: target.to_path_buf(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format_trash_permission_error(&e),
                        ),
                    };
                }
                SafetyError::TrashFailed {
                    path: target.to_path_buf(),
                    reason: e.to_string(),
                }
            })
        }
        #[cfg(not(feature = "mutating-engine"))]
        {
            let _ = &clean_target;
            Err(SafetyError::TrashFailed {
                path: target.to_path_buf(),
                reason: "mutating-engine feature is disabled in read-only build".to_string(),
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safe_remove_target_with_policy_inner(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        shred: bool,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        skip_top_validation: bool,
        staging: StagingPolicy,
    ) -> Result<(), SafetyError> {
        let cancel = CancellationToken::new();
        self.safe_remove_target_with_policy_and_cancel(
            target,
            allowed_root,
            shred,
            policy,
            active_swaps,
            skip_top_validation,
            staging,
            &cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn safe_remove_target_with_policy_and_cancel(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        shred: bool,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        skip_top_validation: bool,
        staging: StagingPolicy,
        cancel: &CancellationToken,
    ) -> Result<(), SafetyError> {
        let whitelist_arc = self.whitelist_snapshot_arc();
        let _whitelist_scope = self.whitelist_scope_with_arc(whitelist_arc);
        if !skip_top_validation {
            self.validate_path_with_swaps(target, allowed_root, active_swaps)?;
        }

        #[cfg(unix)]
        {
            self.safe_remove_target_unix_with_policy(
                target,
                allowed_root,
                shred,
                policy,
                active_swaps,
                staging,
                cancel,
            )
        }
        #[cfg(not(unix))]
        {
            self.safe_remove_target_fallback_with_policy(
                target,
                allowed_root,
                shred,
                policy,
                active_swaps,
                staging,
                cancel,
            )
        }
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn safe_remove_target_unix_with_policy(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        shred: bool,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        staging: StagingPolicy,
        cancel: &CancellationToken,
    ) -> Result<(), SafetyError> {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;

        use nix::fcntl::{AtFlags, OFlag, open, openat};
        use nix::sys::stat::{Mode, SFlag, fstat, fstatat};
        use nix::unistd::{UnlinkatFlags, unlinkat};

        if cancel.is_cancelled() {
            return Err(SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(std::io::ErrorKind::Interrupted),
            });
        }

        let Some(file_name) = target.file_name() else {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "target has no file name".to_string(),
            });
        };
        let parent_path = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_parent =
            std::fs::canonicalize(parent_path).map_err(|source| SafetyError::Io {
                path: parent_path.to_path_buf(),
                source,
            })?;
        if let Some(root) = allowed_root {
            let canon_root = canonicalize_or_lexical(root);
            if !path_starts_with_for_mode(&canon_parent, &canon_root, PathMatchMode::host()) {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: canon_parent,
                    allowed_root: canon_root,
                });
            }
        }
        let resolved_leaf = canon_parent.join(file_name);
        if self.is_protected_path(&resolved_leaf) {
            return Err(SafetyError::ProtectedPath {
                path: resolved_leaf,
                reason: "target resolves into a protected path".to_string(),
            });
        }
        if is_active_swapfile(&resolved_leaf, active_swaps) {
            return Err(SafetyError::ProtectedPath {
                path: resolved_leaf,
                reason: "target resolves into an active swapfile".to_string(),
            });
        }
        let parent_meta =
            std::fs::symlink_metadata(&canon_parent).map_err(|source| SafetyError::Io {
                path: canon_parent.clone(),
                source,
            })?;
        if parent_meta.file_type().is_symlink() {
            return Err(SafetyError::SymlinkEscape {
                path: target.to_path_buf(),
                target: resolve_symlink_target(&canon_parent).unwrap_or(canon_parent),
                allowed_root: allowed_root.unwrap_or(parent_path).to_path_buf(),
            });
        }
        let parent_dir = open(
            &canon_parent,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| SafetyError::Io {
            path: target.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        let fd_stat = fstat(parent_dir.as_fd()).map_err(|err| SafetyError::Io {
            path: canon_parent,
            source: std::io::Error::from(err),
        })?;
        #[allow(clippy::unnecessary_cast)]
        let dev_mismatch = (fd_stat.st_dev as u64) != parent_meta.dev()
            || (fd_stat.st_ino as u64) != parent_meta.ino();
        if dev_mismatch {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "parent directory changed during open (possible symlink/mount TOCTOU)"
                    .to_string(),
            });
        }
        if broomie_platform::is_fd_read_only_filesystem(parent_dir.as_fd()) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }

        let st = fstatat(parent_dir.as_fd(), file_name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(
            |err| SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            },
        )?;
        let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

        if kind == SFlag::S_IFLNK {
            self.validate_path_with_swaps(&resolved_leaf, allowed_root, active_swaps)?;
            return unlinkat(parent_dir.as_fd(), file_name, UnlinkatFlags::NoRemoveDir).map_err(
                |err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                },
            );
        }

        if kind == SFlag::S_IFDIR {
            #[allow(clippy::unnecessary_cast)]
            if (st.st_dev as u64) != (fd_stat.st_dev as u64) {
                return Err(SafetyError::ProtectedPath {
                    path: target.to_path_buf(),
                    reason: "target is an active filesystem mountpoint".to_string(),
                });
            }
            const MAX_DIR_REMOVE_ATTEMPTS: usize = 5;
            const RETRY_BACKOFF_MS: [u64; 4] = [10, 20, 40, 80];
            let open_flags =
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
            let whitelist_arc = self.whitelist_snapshot_arc();
            let walk = UnixDirWalkCtx {
                policy,
                cleanup_root: Some(&resolved_leaf),
                active_swaps,
                shred,
                stat_readonly_leaves: false,
                has_whitelist: !whitelist_arc.is_empty(),
                may_match_roots: self.may_contain_protected_roots(&resolved_leaf, active_swaps),
                cancel,
                whitelist_arc,
            };
            let item_bytes_hint = match staging {
                StagingPolicy::AsyncIfEligible { item_bytes_hint } => Some(item_bytes_hint),
                StagingPolicy::SyncOnly => None,
            };
            for attempt in 0..MAX_DIR_REMOVE_ATTEMPTS {
                if cancel.is_cancelled() {
                    return Err(SafetyError::Io {
                        path: target.to_path_buf(),
                        source: std::io::Error::from(std::io::ErrorKind::Interrupted),
                    });
                }
                let validate_dir =
                    match openat(parent_dir.as_fd(), file_name, open_flags, Mode::empty()) {
                        Ok(d) => d,
                        Err(nix::errno::Errno::ENOENT) if attempt > 0 => return Ok(()),
                        Err(err) => {
                            return Err(SafetyError::Io {
                                path: target.to_path_buf(),
                                source: std::io::Error::from(err),
                            });
                        }
                    };
                let validate_stat = fstat(validate_dir.as_fd()).map_err(|err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                })?;
                #[allow(clippy::unnecessary_cast)]
                if (validate_stat.st_dev as u64) != (fd_stat.st_dev as u64) {
                    return Err(SafetyError::ProtectedPath {
                        path: target.to_path_buf(),
                        reason: "target is an active filesystem mountpoint".to_string(),
                    });
                }
                // Pre-validate every descendant in a single directory-scan FD pass (using lexical
                // checks for non-symlinks) before unlinking any entry so Permanent/Shred cleanups
                // fail atomically without a second readdir/fstatat/canonicalize traversal.
                let mut walk_buf = resolved_leaf.clone();
                let validated = self.validate_dir_descendants_unix_inner(
                    validate_dir,
                    &mut walk_buf,
                    &walk,
                    true,
                    false,
                )?;

                let mut validated_opt = Some(validated);
                if !shred && let Some(bytes_hint) = item_bytes_hint {
                    match try_stage_and_schedule_drain_unix(
                        self,
                        parent_dir.as_fd(),
                        file_name,
                        &resolved_leaf,
                        &validate_stat,
                        &mut validated_opt,
                        policy,
                        active_swaps,
                        bytes_hint,
                        cancel,
                    ) {
                        StageAttempt::StagedAsync => return Ok(()),
                        StageAttempt::FallbackDirect => {}
                    }
                }
                let Some(validated) = validated_opt else {
                    return Ok(());
                };

                let sub_dir = match openat(parent_dir.as_fd(), file_name, open_flags, Mode::empty())
                {
                    Ok(d) => d,
                    Err(nix::errno::Errno::ENOENT) if attempt > 0 => return Ok(()),
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: target.to_path_buf(),
                            source: std::io::Error::from(err),
                        });
                    }
                };
                let sub_stat = fstat(sub_dir.as_fd()).map_err(|err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                })?;
                if sub_stat.st_dev != validate_stat.st_dev
                    || sub_stat.st_ino != validate_stat.st_ino
                {
                    return Err(SafetyError::InvalidPath {
                        path: target.to_path_buf(),
                        reason: "target directory changed between pre-validation and removal"
                            .to_string(),
                    });
                }
                walk_buf.clone_from(&resolved_leaf);
                let unlink_res =
                    unlink_validated_dir_unix(sub_dir, &mut walk_buf, &validated, shred, cancel)
                        .and_then(|()| {
                            unlinkat(parent_dir.as_fd(), file_name, UnlinkatFlags::RemoveDir)
                                .map_err(|err| SafetyError::Io {
                                    path: target.to_path_buf(),
                                    source: std::io::Error::from(err),
                                })
                        });
                match unlink_res {
                    Ok(()) => return Ok(()),
                    Err(err) if is_not_found_safety_error(&err) && attempt > 0 => return Ok(()),
                    Err(err)
                        if is_directory_not_empty_safety_error(&err)
                            && attempt + 1 < MAX_DIR_REMOVE_ATTEMPTS =>
                    {
                        let delay_ms = RETRY_BACKOFF_MS.get(attempt).copied().unwrap_or(80);
                        std::thread::sleep(Duration::from_millis(delay_ms));
                    }
                    Err(err) => return Err(err),
                }
            }
            unreachable!("MAX_DIR_REMOVE_ATTEMPTS > 0 always returns from loop")
        }

        if shred && kind == SFlag::S_IFREG {
            if self.is_unix_stat_cloud_placeholder_entry(&resolved_leaf, &st) {
                tracing::debug!(
                    path = %resolved_leaf.display(),
                    "skipping shred overwrite passes for cloud-only dataless placeholder; unlinking directly"
                );
            } else {
                let fd = match openat(
                    parent_dir.as_fd(),
                    file_name,
                    OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM)
                        if try_make_regular_file_writable_unix(
                            parent_dir.as_fd(),
                            file_name,
                            #[allow(clippy::unnecessary_cast)]
                            (st.st_dev as u64),
                            #[allow(clippy::unnecessary_cast)]
                            (st.st_ino as u64),
                        ) =>
                    {
                        openat(
                            parent_dir.as_fd(),
                            file_name,
                            OFlag::O_WRONLY
                                | OFlag::O_NOFOLLOW
                                | OFlag::O_NONBLOCK
                                | OFlag::O_CLOEXEC,
                            Mode::empty(),
                        )
                        .map_err(|err| SafetyError::Io {
                            path: target.to_path_buf(),
                            source: std::io::Error::from(err),
                        })?
                    }
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: target.to_path_buf(),
                            source: std::io::Error::from(err),
                        });
                    }
                };
                let file = std::fs::File::from(fd);
                let opened_meta = file.metadata().map_err(|source| SafetyError::Io {
                    path: target.to_path_buf(),
                    source,
                })?;
                #[allow(clippy::unnecessary_cast)]
                if !opened_meta.file_type().is_file()
                    || opened_meta.dev() != (st.st_dev as u64)
                    || opened_meta.ino() != (st.st_ino as u64)
                {
                    return Err(SafetyError::InvalidPath {
                        path: target.to_path_buf(),
                        reason: "file changed between pre-validation and shred".to_string(),
                    });
                }
                if opened_meta.nlink() > 1 {
                    tracing::warn!(
                        path = %target.display(),
                        nlink = opened_meta.nlink(),
                        "refusing in-place shred of hardlinked file; unlinking only"
                    );
                } else {
                    shred_open_file(file, target)?;
                }
            }
        }

        unlinkat(parent_dir.as_fd(), file_name, UnlinkatFlags::NoRemoveDir).map_err(|err| {
            SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            }
        })
    }

    #[cfg(not(unix))]
    #[allow(clippy::too_many_arguments)]
    fn safe_remove_target_fallback_with_policy(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        shred: bool,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        staging: StagingPolicy,
        cancel: &CancellationToken,
    ) -> Result<(), SafetyError> {
        if cancel.is_cancelled() {
            return Err(SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(std::io::ErrorKind::Interrupted),
            });
        }
        let whitelist_arc = self.whitelist_snapshot_arc();
        let _whitelist_scope = self.whitelist_scope_with_arc(whitelist_arc);
        let clean_target = normalize_leaf_target(target);
        if broomie_platform::is_read_only_filesystem(&clean_target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let meta = std::fs::symlink_metadata(&clean_target).map_err(|source| SafetyError::Io {
            path: target.to_path_buf(),
            source,
        })?;

        if is_link_like(&meta) {
            if let Some(root) = allowed_root {
                let resolved = resolve_symlink_target(&clean_target)?;
                let norm_root = canonicalize_or_lexical(root);
                if !canonical_path_within(&resolved, &norm_root) {
                    return Err(SafetyError::SymlinkEscape {
                        path: target.to_path_buf(),
                        target: resolved,
                        allowed_root: norm_root,
                    });
                }
            }
            return remove_symlink(&clean_target).map_err(|source| SafetyError::Io {
                path: target.to_path_buf(),
                source,
            });
        }

        if let Some(root) = allowed_root {
            let norm_root = canonicalize_or_lexical(root);
            let resolved = canonicalize_or_lexical(&clean_target);
            if !canonical_path_within(&resolved, &norm_root) {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: resolved,
                    allowed_root: norm_root,
                });
            }
        }

        if meta.file_type().is_dir() {
            if is_mountpoint_boundary(&clean_target, &meta) {
                return Err(SafetyError::ProtectedPath {
                    path: target.to_path_buf(),
                    reason: "target is an active filesystem mountpoint".to_string(),
                });
            }
            self.validate_dir_descendants_safe(
                &clean_target,
                policy,
                Some(&clean_target),
                active_swaps,
            )?;
            #[cfg(windows)]
            let top_volume = windows_volume_root(&clean_target);
            #[cfg(not(windows))]
            let top_volume: Option<String> = None;

            if !shred
                && let StagingPolicy::AsyncIfEligible { item_bytes_hint } = staging
                && matches!(
                    try_stage_and_schedule_drain_fallback(
                        self,
                        &clean_target,
                        top_volume.as_deref(),
                        policy,
                        active_swaps,
                        item_bytes_hint,
                        cancel,
                    ),
                    StageAttempt::StagedAsync
                )
            {
                return Ok(());
            }

            return self.safe_remove_dir_recursive_fallback(
                &clean_target,
                shred,
                policy,
                Some(&clean_target),
                active_swaps,
            );
        }

        if shred
            && meta.file_type().is_file()
            && !self.is_cloud_placeholder_metadata_path(&clean_target, &meta)
        {
            shred_regular_file(&clean_target)?;
        }
        remove_file_clearing_readonly(&clean_target).map_err(|source| SafetyError::Io {
            path: target.to_path_buf(),
            source,
        })
    }

    #[cfg(not(unix))]
    pub(super) fn safe_remove_dir_recursive_fallback(
        &self,
        dir: &Path,
        shred: bool,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        const MAX_DIR_REMOVE_ATTEMPTS: usize = 5;
        const RETRY_BACKOFF_MS: [u64; 4] = [10, 20, 40, 80];
        for attempt in 0..MAX_DIR_REMOVE_ATTEMPTS {
            match self.safe_remove_dir_recursive_fallback_once(
                dir,
                shred,
                policy,
                cleanup_root,
                active_swaps,
            ) {
                Ok(()) => return Ok(()),
                Err(err) if is_not_found_safety_error(&err) && attempt > 0 => return Ok(()),
                Err(err)
                    if is_directory_not_empty_safety_error(&err)
                        && attempt + 1 < MAX_DIR_REMOVE_ATTEMPTS =>
                {
                    let delay_ms = RETRY_BACKOFF_MS.get(attempt).copied().unwrap_or(80);
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!("MAX_DIR_REMOVE_ATTEMPTS > 0 always returns from loop")
    }

    #[cfg(not(unix))]
    fn safe_remove_dir_recursive_fallback_once(
        &self,
        dir: &Path,
        shred: bool,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        if broomie_platform::is_read_only_filesystem(dir) {
            return Err(SafetyError::ProtectedPath {
                path: dir.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let dir_meta = std::fs::symlink_metadata(dir).map_err(|source| SafetyError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        if is_link_like(&dir_meta) || !dir_meta.file_type().is_dir() {
            return Err(SafetyError::InvalidPath {
                path: dir.to_path_buf(),
                reason: "directory target changed to non-directory during recursive removal"
                    .to_string(),
            });
        }
        #[cfg(windows)]
        let top_volume = windows_volume_root(dir);
        #[cfg(not(windows))]
        let top_volume: Option<String> = None;

        let whitelist_arc = self.whitelist_snapshot_arc();
        let ctx = FallbackDeleteCtx {
            shred,
            policy,
            cleanup_root,
            active_swaps,
            top_volume: top_volume.as_deref(),
            has_whitelist: !whitelist_arc.is_empty(),
            may_match_roots: self.may_contain_protected_roots(dir, active_swaps),
            whitelist_arc,
        };
        let _wl = self.whitelist_scope_with_arc(std::sync::Arc::clone(&ctx.whitelist_arc));
        self.safe_remove_dir_recursive_fallback_ctx(dir, &dir_meta, &ctx)
    }

    #[cfg(not(unix))]
    fn safe_remove_dir_recursive_fallback_ctx(
        &self,
        dir: &Path,
        dir_meta: &std::fs::Metadata,
        ctx: &FallbackDeleteCtx<'_>,
    ) -> Result<(), SafetyError> {
        use rayon::prelude::*;

        #[cfg(not(windows))]
        if dir_meta.permissions().readonly() {
            let _ = clear_readonly_if_non_symlink(dir);
        }
        #[cfg(windows)]
        let _ = dir_meta;

        let entries = std::fs::read_dir(dir).map_err(|source| SafetyError::Io {
            path: dir.to_path_buf(),
            source,
        })?;

        let mut subdirs: Vec<(PathBuf, std::fs::Metadata)> = Vec::new();
        let mut files: Vec<PathBuf> = Vec::new();

        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(source) => {
                    return Err(SafetyError::Io {
                        path: dir.to_path_buf(),
                        source,
                    });
                }
            };
            let child = entry.path();
            if ctx.may_match_roots && is_active_swapfile(&child, ctx.active_swaps) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "active swapfile encountered during recursive removal".to_string(),
                });
            }
            let file_name = entry.file_name();
            let is_protected = if ctx.may_match_roots {
                self.is_protected_path_lexical_check(&child, ctx.policy)
            } else {
                self.is_protected_descendant_leaf_lexical(&file_name, &child, ctx.policy)
            };
            if is_protected {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "protected entry encountered during recursive removal".to_string(),
                });
            }
            if ctx.has_whitelist && self.is_whitelisted_descendant(&child) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "descendant matches user whitelist entry in <config_dir>/whitelist"
                        .to_string(),
                });
            }

            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(_) => match std::fs::symlink_metadata(&child) {
                    Ok(m) => m,
                    Err(source) if is_not_found_io_err(&source) => continue,
                    Err(source) => {
                        return Err(SafetyError::Io {
                            path: child,
                            source,
                        });
                    }
                },
            };

            if is_link_like(&meta) {
                if let Err(err) = self.validate_nested_symlink_with_raw(
                    &child,
                    None,
                    ctx.policy,
                    ctx.cleanup_root,
                    ctx.active_swaps,
                ) {
                    if is_not_found_safety_error(&err) {
                        continue;
                    }
                    return Err(err);
                }
                if let Err(source) = remove_symlink(&child)
                    && !is_not_found_io_err(&source)
                {
                    return Err(SafetyError::Io {
                        path: child,
                        source,
                    });
                }
            } else if meta.file_type().is_dir() {
                #[cfg(windows)]
                if ctx.may_match_roots
                    && let Some(top_vol) = ctx.top_volume
                    && windows_volume_root(&child)
                        .is_some_and(|child_vol| !child_vol.eq_ignore_ascii_case(top_vol))
                {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason: "cross-mount filesystem boundary encountered during removal"
                            .to_string(),
                    });
                }
                #[cfg(not(windows))]
                if is_mountpoint_boundary(&child, &meta) {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason: "cross-mount filesystem boundary encountered during removal"
                            .to_string(),
                    });
                }
                subdirs.push((child, meta));
            } else {
                if ctx.shred
                    && meta.file_type().is_file()
                    && !self.is_cloud_placeholder_metadata_path(&child, &meta)
                    && let Err(err) = shred_regular_file(&child)
                {
                    if is_not_found_safety_error(&err) {
                        continue;
                    }
                    return Err(err);
                }
                files.push(child);
            }
        }

        if files.len() >= 16 {
            run_in_safety_pool(|| {
                files.par_iter().try_for_each(|child| {
                    if let Err(source) = remove_file_clearing_readonly(child)
                        && !is_not_found_io_err(&source)
                    {
                        return Err(SafetyError::Io {
                            path: child.clone(),
                            source,
                        });
                    }
                    Ok(())
                })
            })?;
        } else {
            for child in &files {
                if let Err(source) = remove_file_clearing_readonly(child)
                    && !is_not_found_io_err(&source)
                {
                    return Err(SafetyError::Io {
                        path: child.clone(),
                        source,
                    });
                }
            }
        }

        if subdirs.len() >= 2 {
            run_in_safety_pool(|| {
                subdirs.par_iter().try_for_each(|(child, child_meta)| {
                    let _wl =
                        self.whitelist_scope_with_arc(std::sync::Arc::clone(&ctx.whitelist_arc));
                    if let Err(err) =
                        self.safe_remove_dir_recursive_fallback_ctx(child, child_meta, ctx)
                        && !is_not_found_safety_error(&err)
                    {
                        return Err(err);
                    }
                    Ok(())
                })
            })?;
        } else {
            for (child, child_meta) in &subdirs {
                if let Err(err) =
                    self.safe_remove_dir_recursive_fallback_ctx(child, child_meta, ctx)
                    && !is_not_found_safety_error(&err)
                {
                    return Err(err);
                }
            }
        }

        if let Err(source) = remove_dir_clearing_readonly(dir)
            && !is_not_found_io_err(&source)
        {
            return Err(SafetyError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
        Ok(())
    }
}

#[cfg(not(unix))]
struct FallbackDeleteCtx<'a> {
    shred: bool,
    policy: DescendantExemptionPolicy,
    cleanup_root: Option<&'a Path>,
    active_swaps: &'a HashSet<PathBuf>,
    top_volume: Option<&'a str>,
    has_whitelist: bool,
    may_match_roots: bool,
    whitelist_arc: std::sync::Arc<Vec<String>>,
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
enum MiseVersionToken {
    Text(String),
    Num(u64),
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct MiseVersionKey {
    core_parts: Vec<MiseVersionToken>,
    is_stable: bool,
    pre_parts: Vec<MiseVersionToken>,
    raw: String,
}

impl MiseVersionKey {
    fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        let stripped = match trimmed.as_bytes() {
            [b'v' | b'V', next, ..] if next.is_ascii_digit() => &trimmed[1..],
            _ => trimmed,
        };
        let (core, pre) = match stripped.split_once('-') {
            Some((c, p)) if c.chars().any(|ch| ch.is_ascii_digit()) => (c, Some(p)),
            _ => (stripped, None),
        };
        Self {
            core_parts: tokenize_mise_version_part(core),
            is_stable: pre.is_none(),
            pre_parts: pre.map(tokenize_mise_version_part).unwrap_or_default(),
            raw: trimmed.to_string(),
        }
    }
}

fn tokenize_mise_version_part(part: &str) -> Vec<MiseVersionToken> {
    let mut tokens = Vec::new();
    let mut chars = part.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if matches!(ch, '.' | '-' | '_' | '+') {
            chars.next();
            continue;
        }
        if ch.is_ascii_digit() {
            let mut digits = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() {
                    digits.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            if let Ok(num) = digits.parse::<u64>() {
                tokens.push(MiseVersionToken::Num(num));
            } else {
                tokens.push(MiseVersionToken::Text(digits));
            }
        } else {
            let mut text = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_digit() || matches!(c, '.' | '-' | '_' | '+') {
                    break;
                }
                text.push(c.to_ascii_lowercase());
                chars.next();
            }
            if !text.is_empty() {
                tokens.push(MiseVersionToken::Text(text));
            }
        }
    }
    tokens
}

fn strip_ansi_and_normalize_controls_local(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if ('\x40'..='\x7e').contains(&next) {
                            chars.next();
                            break;
                        }
                        if !('\x20'..='\x3f').contains(&next) {
                            break;
                        }
                        chars.next();
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if next == '\n' || next == '\r' {
                            break;
                        }
                        chars.next();
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(c) if ('\x20'..='\x2f').contains(&c) => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if ('\x30'..='\x7e').contains(&next) {
                            chars.next();
                            break;
                        }
                        if !('\x20'..='\x2f').contains(&next) {
                            break;
                        }
                        chars.next();
                    }
                }
                Some(c) if ('\x30'..='\x7e').contains(&c) => {
                    chars.next();
                }
                _ => {}
            }
            continue;
        }
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' => out.push('\n'),
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn is_mise_shim_text_lower(lower: &str) -> bool {
    lower.contains("no version is set for shim")
        || (lower.contains("mise error")
            && (lower.contains("shim:")
                || lower.contains("no version")
                || lower.contains("not installed")))
}

fn is_mise_boilerplate_line_lower(lower: &str) -> bool {
    lower.starts_with("mise error version:")
        || lower.starts_with("mise error run with --verbose")
        || lower.starts_with("mise error run with `mise")
}

pub(super) fn is_mise_unconfigured_shim_error(program: &str, err: &BroomieError) -> bool {
    let BroomieError::CommandFailed {
        program: err_prog,
        reason,
    } = err
    else {
        return false;
    };
    if classify_cli_tool_unavailable_reason(program, reason)
        != Some(CliToolUnavailableKind::UnconfiguredShim)
    {
        return false;
    }
    if classify_cli_tool_unavailable_reason(err_prog, reason)
        != Some(CliToolUnavailableKind::UnconfiguredShim)
    {
        return false;
    }
    let cleaned = strip_ansi_and_normalize_controls_local(reason);
    is_mise_shim_text_lower(&cleaned.to_ascii_lowercase())
}

fn truncate_middle_single_line(text: &str, max_chars: usize) -> String {
    let single = text.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_middle_chars(&single, max_chars)
}

fn format_safety_error_compact(se: &SafetyError) -> String {
    const COMPACT_PATH_CHARS: usize = 48;
    match se {
        SafetyError::ProtectedPath { path, reason } => format!(
            "safety violation: protected path cannot be cleaned: {} ({})",
            compact_path_display(path, COMPACT_PATH_CHARS),
            compact_embedded_long_paths(reason)
        ),
        SafetyError::SymlinkEscape {
            path,
            target,
            allowed_root,
        } => format!(
            "safety violation: symlink escape rejected: {} points to {} outside {}",
            compact_path_display(path, COMPACT_PATH_CHARS),
            compact_path_display(target, COMPACT_PATH_CHARS),
            compact_path_display(allowed_root, COMPACT_PATH_CHARS)
        ),
        SafetyError::ActiveProcess { path, pids } => format!(
            "safety violation: active process guard blocked clean on {} (PIDs: {pids:?})",
            compact_path_display(path, COMPACT_PATH_CHARS)
        ),
        SafetyError::ProcessProbeInconclusive { path, reason } => format!(
            "safety violation: Process probe inconclusive (fail-closed) for {}: {}",
            compact_path_display(path, COMPACT_PATH_CHARS),
            compact_embedded_long_paths(reason)
        ),
        SafetyError::SqliteWalActive { path, wal_path } => format!(
            "safety violation: Active SQLite WAL in-use for {} ({})",
            compact_path_display(path, COMPACT_PATH_CHARS),
            compact_path_display(wal_path, COMPACT_PATH_CHARS)
        ),
        SafetyError::RequiresElevation { path, command } => format!(
            "safety violation: item requires elevation ({}): {}",
            compact_embedded_long_paths(command),
            compact_path_display(path, COMPACT_PATH_CHARS)
        ),
        SafetyError::InvalidPath { path, reason } => format!(
            "safety violation: invalid clean target {}: {}",
            compact_path_display(path, COMPACT_PATH_CHARS),
            compact_embedded_long_paths(reason)
        ),
        SafetyError::Io { path, source } => format!(
            "safety violation: I/O error on {}: {}",
            compact_path_display(path, COMPACT_PATH_CHARS),
            compact_embedded_long_paths(&source.to_string())
        ),
        SafetyError::TrashFailed { path, reason } => format!(
            "safety violation: failed to move {} to Trash: {}",
            compact_path_display(path, COMPACT_PATH_CHARS),
            compact_embedded_long_paths(reason)
        ),
    }
}

fn format_error_detail_for_context(err: &BroomieError, max_chars: usize) -> String {
    let raw = match err {
        BroomieError::SafetyViolation(se) => format_safety_error_compact(se),
        BroomieError::CommandFailed { reason, .. } => {
            compact_embedded_long_paths(&strip_ansi_and_normalize_controls_local(reason))
        }
        other => compact_embedded_long_paths(&strip_ansi_and_normalize_controls_local(
            &other.to_string(),
        )),
    };
    truncate_middle_single_line(&raw, max_chars)
}

fn extract_mise_shim_single_line(reason: &str, max_chars: usize) -> String {
    let cleaned = strip_ansi_and_normalize_controls_local(reason);
    let lines: Vec<&str> = cleaned
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let chosen = lines
        .iter()
        .copied()
        .find(|line| {
            let lower = line.to_ascii_lowercase();
            !is_mise_boilerplate_line_lower(&lower) && is_mise_shim_text_lower(&lower)
        })
        .or_else(|| {
            lines
                .iter()
                .copied()
                .find(|line| !is_mise_boilerplate_line_lower(&line.to_ascii_lowercase()))
        })
        .unwrap_or(cleaned.as_str());
    let compacted = compact_embedded_long_paths(chosen);
    truncate_middle_single_line(&compacted, max_chars)
}

pub(super) fn format_cli_fallback_context(
    program: &str,
    initial_err: &BroomieError,
    retry_failure: Option<&(PathBuf, BroomieError)>,
) -> String {
    const MAX_CONTEXT_DETAIL_CHARS: usize = 240;
    const MAX_RETRY_DETAIL_CHARS: usize = 160;

    let initial_detail = match initial_err {
        BroomieError::CommandFailed { reason, .. } => {
            if is_mise_unconfigured_shim_error(program, initial_err) {
                let single_line = extract_mise_shim_single_line(reason, MAX_CONTEXT_DETAIL_CHARS);
                format!("fallback after `{program}` failed: {single_line}")
            } else {
                let sanitized = sanitize_cli_shim_error(
                    program,
                    BroomieError::CommandFailed {
                        program: program.to_string(),
                        reason: reason.clone(),
                    },
                );
                let sanitized_reason = match sanitized {
                    BroomieError::CommandFailed { reason, .. } => reason,
                    other => other.to_string(),
                };
                let compacted = compact_embedded_long_paths(&sanitized_reason);
                format!(
                    "fallback after `{program}` unavailable: {}",
                    truncate_middle_single_line(&compacted, MAX_CONTEXT_DETAIL_CHARS)
                )
            }
        }
        other => format!(
            "fallback after `{program}` failed: {}",
            format_error_detail_for_context(other, MAX_CONTEXT_DETAIL_CHARS)
        ),
    };

    if let Some((resolved_exe, retry_err)) = retry_failure {
        let retry_detail = format_error_detail_for_context(retry_err, MAX_RETRY_DETAIL_CHARS);
        format!(
            "{initial_detail}; resolved installed binary `{}` also failed: {retry_detail}",
            resolved_exe.display()
        )
    } else {
        initial_detail
    }
}

fn enrich_cli_fallback_error(
    fallback_err: BroomieError,
    context: &str,
) -> (BroomieError, Option<String>) {
    match fallback_err {
        BroomieError::SafetyViolation(se) => match se {
            SafetyError::ProtectedPath { path, reason } => (
                BroomieError::SafetyViolation(SafetyError::ProtectedPath {
                    path,
                    reason: format!("{reason}; {context}"),
                }),
                None,
            ),
            SafetyError::InvalidPath { path, reason } => (
                BroomieError::SafetyViolation(SafetyError::InvalidPath {
                    path,
                    reason: format!("{reason}; {context}"),
                }),
                None,
            ),
            SafetyError::TrashFailed { path, reason } => (
                BroomieError::SafetyViolation(SafetyError::TrashFailed {
                    path,
                    reason: format!("{reason}; {context}"),
                }),
                None,
            ),
            SafetyError::ProcessProbeInconclusive { path, reason } => (
                BroomieError::SafetyViolation(SafetyError::ProcessProbeInconclusive {
                    path,
                    reason: format!("{reason}; {context}"),
                }),
                None,
            ),
            SafetyError::Io { path, source } => {
                let kind = source.kind();
                (
                    BroomieError::SafetyViolation(SafetyError::Io {
                        path,
                        source: std::io::Error::new(kind, format!("{source}; {context}")),
                    }),
                    None,
                )
            }
            other => (
                BroomieError::SafetyViolation(other),
                Some(context.to_string()),
            ),
        },
        BroomieError::Io(source) => {
            let kind = source.kind();
            (
                BroomieError::Io(std::io::Error::new(kind, format!("{source}; {context}"))),
                None,
            )
        }
        BroomieError::CommandFailed { program, reason } => (
            BroomieError::CommandFailed {
                program,
                reason: format!("{reason}; {context}"),
            },
            None,
        ),
        BroomieError::Other(msg) => (BroomieError::Other(format!("{msg}; {context}")), None),
        other => (BroomieError::Other(format!("{other}; {context}")), None),
    }
}

const WINDOWS_MISE_EXE_SUFFIXES: &[&str] = &[".exe", ".cmd", ".bat", ".com"];

fn strip_windows_exe_suffix(name: &str) -> &str {
    let lower = name.to_ascii_lowercase();
    for suffix in WINDOWS_MISE_EXE_SUFFIXES {
        if lower.ends_with(suffix) && name.len() > suffix.len() {
            return &name[..name.len() - suffix.len()];
        }
    }
    name
}

fn has_windows_runnable_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let dot_ext = format!(".{}", ext.to_ascii_lowercase());
    WINDOWS_MISE_EXE_SUFFIXES.contains(&dot_ext.as_str())
}

fn parse_mise_program_names(
    program: &str,
    windows_mode: bool,
) -> Option<(Vec<&'static str>, String, Vec<String>)> {
    if program.is_empty() || program.starts_with('-') || has_unsafe_control_or_nul(program) {
        return None;
    }
    let basename = basename_any_os(program);
    if basename.is_empty()
        || basename == "."
        || basename == ".."
        || basename.contains('/')
        || basename.contains('\\')
        || basename.contains('\0')
    {
        return None;
    }
    let stem = strip_windows_exe_suffix(basename);
    if stem.is_empty() || stem == "." || stem == ".." {
        return None;
    }
    let stem_lower = stem.to_ascii_lowercase();
    if stem_lower == "shims" {
        return None;
    }

    let mut aliases: Vec<&'static str> = match stem_lower.as_str() {
        "npm" | "npx" | "corepack" => vec!["node"],
        "pip" | "pip3" | "python3" => vec!["python"],
        "cargo" | "rustc" | "rustfmt" | "clippy-driver" => vec!["rust"],
        "gofmt" => vec!["go"],
        "gem" | "bundle" | "bundler" => vec!["ruby"],
        "yarn" | "pnpm" => vec!["node"],
        _ => Vec::new(),
    };
    aliases.retain(|a| *a != stem_lower.as_str());

    let mut exe_names = Vec::new();
    let mut push_exe = |name: String| {
        if !exe_names
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&name))
        {
            exe_names.push(name);
        }
    };
    if windows_mode {
        if has_windows_runnable_ext(Path::new(basename)) {
            push_exe(basename.to_string());
        }
        for suffix in WINDOWS_MISE_EXE_SUFFIXES {
            push_exe(format!("{stem}{suffix}"));
        }
    } else {
        push_exe(stem.to_string());
    }

    Some((aliases, stem_lower, exe_names))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathMatchMode {
    LinuxCaseSensitive,
    MacosCaseInsensitive,
    WindowsCaseInsensitive,
}

impl PathMatchMode {
    #[cfg_attr(not(unix), allow(dead_code))]
    const fn host() -> Self {
        if cfg!(target_os = "windows") {
            Self::WindowsCaseInsensitive
        } else if cfg!(target_os = "macos") {
            Self::MacosCaseInsensitive
        } else {
            Self::LinuxCaseSensitive
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WindowsPathRoot {
    Relative,
    Rooted,
    DriveAbs(u8),
    DriveRel(u8),
    Unc { server: String, share: String },
    Device,
}

fn posix_path_components(path: &Path, case_insensitive: bool) -> (bool, Vec<String>) {
    let raw = path.to_string_lossy();
    let is_abs = raw.starts_with('/');
    let mut parts: Vec<String> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| last != "..") {
                    parts.pop();
                } else if !is_abs {
                    parts.push("..".to_string());
                }
            }
            other => {
                if case_insensitive {
                    parts.push(other.to_lowercase());
                } else {
                    parts.push(other.to_string());
                }
            }
        }
    }
    (is_abs, parts)
}

fn windows_path_components(path: &Path) -> Option<(WindowsPathRoot, Vec<String>)> {
    let raw = path.to_string_lossy().replace('\\', "/");
    let (is_unc, is_verbatim, had_namespace_prefix, rest) = if raw
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"//?/unc/"))
    {
        (true, true, true, &raw[8..])
    } else if raw
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"//./unc/"))
    {
        (true, false, true, &raw[8..])
    } else if let Some(after) = raw.strip_prefix("//?/") {
        (false, true, true, after)
    } else if let Some(after) = raw.strip_prefix("//./") {
        (false, false, true, after)
    } else if let Some(after) = raw.strip_prefix("//") {
        (true, false, false, after)
    } else {
        (false, false, false, raw.as_str())
    };
    if rest.is_empty() {
        return None;
    }

    let (root, body) = if is_unc {
        let mut segs = rest.splitn(3, '/');
        let server = segs.next().unwrap_or("");
        let share = segs.next().unwrap_or("");
        if server.is_empty()
            || server == "."
            || server == ".."
            || share.is_empty()
            || share == "."
            || share == ".."
        {
            return None;
        }
        let remainder = segs.next().unwrap_or("");
        (
            WindowsPathRoot::Unc {
                server: server.to_lowercase(),
                share: share.to_lowercase(),
            },
            remainder,
        )
    } else if rest.len() >= 2
        && rest.as_bytes()[0].is_ascii_alphabetic()
        && rest.as_bytes()[1] == b':'
    {
        let drive = rest.as_bytes()[0].to_ascii_lowercase();
        let after_drive = &rest[2..];
        if after_drive.starts_with('/') {
            (WindowsPathRoot::DriveAbs(drive), after_drive)
        } else if had_namespace_prefix {
            (WindowsPathRoot::Device, rest)
        } else {
            (WindowsPathRoot::DriveRel(drive), after_drive)
        }
    } else if had_namespace_prefix {
        (WindowsPathRoot::Device, rest)
    } else if rest.starts_with('/') {
        (WindowsPathRoot::Rooted, rest)
    } else {
        (WindowsPathRoot::Relative, rest)
    };

    let is_relative = matches!(
        root,
        WindowsPathRoot::Relative | WindowsPathRoot::DriveRel(_)
    );
    let mut parts: Vec<String> = Vec::new();
    for seg in body.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| last != "..") {
                    parts.pop();
                } else if is_relative {
                    parts.push("..".to_string());
                }
            }
            other => {
                if is_verbatim {
                    parts.push(other.to_lowercase());
                } else {
                    let cleaned = other.trim_end_matches(['.', ' ']);
                    if cleaned.is_empty() {
                        parts.push(other.to_lowercase());
                    } else {
                        parts.push(cleaned.to_lowercase());
                    }
                }
            }
        }
    }
    if matches!(root, WindowsPathRoot::Device) && parts.is_empty() {
        return None;
    }
    Some((root, parts))
}

pub(super) fn path_starts_with_for_mode(path: &Path, prefix: &Path, mode: PathMatchMode) -> bool {
    if path.as_os_str().is_empty() || prefix.as_os_str().is_empty() {
        return false;
    }
    match mode {
        PathMatchMode::LinuxCaseSensitive | PathMatchMode::MacosCaseInsensitive => {
            let case_insensitive = matches!(mode, PathMatchMode::MacosCaseInsensitive);
            let (path_abs, path_parts) = posix_path_components(path, case_insensitive);
            let (prefix_abs, prefix_parts) = posix_path_components(prefix, case_insensitive);
            if path_abs != prefix_abs {
                return false;
            }
            if !prefix_abs && prefix_parts.is_empty() {
                return path_parts.is_empty();
            }
            path_parts.starts_with(&prefix_parts)
        }
        PathMatchMode::WindowsCaseInsensitive => {
            let (Some((path_root, path_parts)), Some((prefix_root, prefix_parts))) = (
                windows_path_components(path),
                windows_path_components(prefix),
            ) else {
                return false;
            };
            if path_root != prefix_root {
                return false;
            }
            match prefix_root {
                WindowsPathRoot::Relative | WindowsPathRoot::DriveRel(_) => {
                    if prefix_parts.is_empty() {
                        return path_parts.is_empty();
                    }
                }
                WindowsPathRoot::Device => {
                    if prefix_parts.is_empty() {
                        return false;
                    }
                }
                WindowsPathRoot::Unc { .. }
                | WindowsPathRoot::Rooted
                | WindowsPathRoot::DriveAbs(_) => {}
            }
            path_parts.starts_with(&prefix_parts)
        }
    }
}

fn is_absolute_for_mode(path: &Path, windows_mode: bool) -> bool {
    if path.is_absolute() {
        return true;
    }
    let bytes = path.as_os_str().as_encoded_bytes();
    if !windows_mode {
        return bytes.starts_with(b"/");
    }
    bytes.starts_with(br"\\")
        || bytes.starts_with(b"//")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
}

pub(super) fn collect_mise_data_dirs<F>(
    home: &Path,
    scope_env_to_home: bool,
    windows_mode: bool,
    macos_mode: bool,
    mut get_env: F,
) -> Vec<PathBuf>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let mut dirs = Vec::new();
    let mut push_unique = |dir: PathBuf| {
        if !dir.as_os_str().is_empty() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    };
    let scoped_env_path = |raw: Option<std::ffi::OsString>| -> Option<PathBuf> {
        let val = raw?;
        if val.is_empty() {
            return None;
        }
        let path = PathBuf::from(val);
        if !is_absolute_for_mode(&path, windows_mode) {
            return None;
        }
        let path_mode = if windows_mode {
            PathMatchMode::WindowsCaseInsensitive
        } else if macos_mode {
            PathMatchMode::MacosCaseInsensitive
        } else {
            PathMatchMode::LinuxCaseSensitive
        };
        if scope_env_to_home && !path_starts_with_for_mode(&path, home, path_mode) {
            return None;
        }
        Some(path)
    };

    if let Some(mise_data_dir) = scoped_env_path(get_env("MISE_DATA_DIR")) {
        push_unique(mise_data_dir);
    }
    if let Some(xdg_data_home) = scoped_env_path(get_env("XDG_DATA_HOME")) {
        push_unique(xdg_data_home.join("mise"));
    }
    push_unique(home.join(".local").join("share").join("mise"));
    if macos_mode {
        push_unique(
            home.join("Library")
                .join("Application Support")
                .join("mise"),
        );
    }
    if windows_mode {
        if let Some(local_app_data) = scoped_env_path(get_env("LOCALAPPDATA")) {
            push_unique(local_app_data.join("mise"));
        }
        push_unique(home.join("AppData").join("Local").join("mise"));
    }

    dirs
}

fn path_has_shims_component(path: &Path) -> bool {
    path.components().any(|comp| {
        matches!(
            comp,
            Component::Normal(seg) if seg.to_string_lossy().eq_ignore_ascii_case("shims")
        )
    })
}

#[cfg(any(unix, test))]
pub(super) fn is_mise_uid_owner(owner_uid: u32, euid: u32) -> bool {
    owner_uid == euid
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedMiseBinary {
    pub(super) exe: PathBuf,
    pub(super) bin_dir: Option<PathBuf>,
}

fn is_safe_mise_owned_dir(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !meta.is_dir() || (meta.permissions().mode() & 0o002) != 0 {
            return false;
        }
        let euid = nix::unistd::geteuid().as_raw();
        is_mise_uid_owner(meta.uid(), euid)
    }
    #[cfg(not(unix))]
    {
        meta.is_dir()
    }
}

fn validate_safe_mise_bin_dir(
    canon_installs: &Path,
    canon_tool_dir: &Path,
    dir: &Path,
) -> Option<PathBuf> {
    let canon_dir = std::fs::canonicalize(dir).ok()?;
    if !canonical_path_within(&canon_dir, canon_tool_dir) || canon_dir == canon_tool_dir {
        return None;
    }
    if let Ok(rel) = canon_dir.strip_prefix(canon_installs)
        && path_has_shims_component(rel)
    {
        return None;
    }
    let mut cur = Some(canon_dir.as_path());
    while let Some(d) = cur {
        if !canonical_path_within(d, canon_tool_dir) {
            break;
        }
        if !is_safe_mise_owned_dir(d) {
            return None;
        }
        if d == canon_tool_dir {
            break;
        }
        cur = d.parent();
    }
    Some(canon_dir)
}

fn validate_mise_installed_candidate(
    canon_installs: &Path,
    canon_tool_dir: &Path,
    candidate: &Path,
    windows_mode: bool,
) -> Option<PathBuf> {
    let canon_exe = std::fs::canonicalize(candidate).ok()?;
    if !canonical_path_within(&canon_exe, canon_tool_dir) || canon_exe == canon_tool_dir {
        return None;
    }
    if let Ok(rel_cand) = canon_exe.strip_prefix(canon_installs)
        && path_has_shims_component(rel_cand)
    {
        return None;
    }
    if canon_exe
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("shims"))
    {
        return None;
    }

    let mut cur = canon_exe.parent();
    while let Some(dir) = cur {
        if !canonical_path_within(dir, canon_tool_dir) {
            break;
        }
        if !is_safe_mise_owned_dir(dir) {
            return None;
        }
        if dir == canon_tool_dir {
            break;
        }
        cur = dir.parent();
    }

    let link_meta = std::fs::symlink_metadata(&canon_exe).ok()?;
    if is_link_like(&link_meta) || !link_meta.is_file() {
        return None;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = link_meta.permissions().mode();
        if (mode & 0o002) != 0 {
            return None;
        }
        let euid = nix::unistd::geteuid().as_raw();
        if !is_mise_uid_owner(link_meta.uid(), euid) {
            return None;
        }
        if windows_mode {
            if !has_windows_runnable_ext(&canon_exe) {
                return None;
            }
        } else if (mode & 0o111) == 0 {
            return None;
        }
    }
    #[cfg(not(unix))]
    {
        if windows_mode && !has_windows_runnable_ext(&canon_exe) {
            return None;
        }
    }

    Some(canon_exe)
}

fn find_mise_exe_in_version_dir(
    canon_installs: &Path,
    canon_tool_dir: &Path,
    ver_dir: &Path,
    exe_names: &[String],
    windows_mode: bool,
) -> Option<ResolvedMiseBinary> {
    let bin_dir = ver_dir.join("bin");
    if let Some(canon_bin_dir) =
        validate_safe_mise_bin_dir(canon_installs, canon_tool_dir, &bin_dir)
    {
        for exe_name in exe_names {
            let bin_cand = canon_bin_dir.join(exe_name);
            if let Some(resolved) = validate_mise_installed_candidate(
                canon_installs,
                canon_tool_dir,
                &bin_cand,
                windows_mode,
            ) {
                return Some(ResolvedMiseBinary {
                    exe: resolved,
                    bin_dir: Some(canon_bin_dir),
                });
            }
        }
    }
    if let Some(canon_ver_dir) = validate_safe_mise_bin_dir(canon_installs, canon_tool_dir, ver_dir)
    {
        for exe_name in exe_names {
            let root_cand = canon_ver_dir.join(exe_name);
            if let Some(resolved) = validate_mise_installed_candidate(
                canon_installs,
                canon_tool_dir,
                &root_cand,
                windows_mode,
            ) {
                return Some(ResolvedMiseBinary {
                    exe: resolved,
                    bin_dir: Some(canon_ver_dir),
                });
            }
        }
    }
    None
}

fn find_mise_exe_in_tool_dir(
    canon_installs: &Path,
    tool_dir: &Path,
    exe_names: &[String],
    windows_mode: bool,
) -> Option<ResolvedMiseBinary> {
    let canon_tool_dir = std::fs::canonicalize(tool_dir).ok()?;
    if !canonical_path_within(&canon_tool_dir, canon_installs) || canon_tool_dir == canon_installs {
        return None;
    }
    if !is_safe_mise_owned_dir(&canon_tool_dir) {
        return None;
    }
    if let Ok(rel_tool) = canon_tool_dir.strip_prefix(canon_installs)
        && path_has_shims_component(rel_tool)
    {
        return None;
    }

    let latest_dir = tool_dir.join("latest");
    if latest_dir.is_dir()
        && let Some(resolved) = find_mise_exe_in_version_dir(
            canon_installs,
            &canon_tool_dir,
            &latest_dir,
            exe_names,
            windows_mode,
        )
    {
        return Some(resolved);
    }

    let entries = std::fs::read_dir(tool_dir).ok()?;
    let mut versions: Vec<(MiseVersionKey, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name_os = entry.file_name();
            let name = name_os.to_str()?;
            if name.starts_with('.')
                || name.eq_ignore_ascii_case("latest")
                || name.eq_ignore_ascii_case("shims")
            {
                return None;
            }
            let path = entry.path();
            if !path.is_dir() {
                return None;
            }
            Some((MiseVersionKey::parse(name), path))
        })
        .collect();
    versions.sort_by(|(a_key, _), (b_key, _)| b_key.cmp(a_key));

    for (_, ver_dir) in versions {
        if let Some(resolved) = find_mise_exe_in_version_dir(
            canon_installs,
            &canon_tool_dir,
            &ver_dir,
            exe_names,
            windows_mode,
        ) {
            return Some(resolved);
        }
    }
    None
}

pub(super) fn resolve_mise_installed_target_with<F>(
    program: &str,
    home: &Path,
    scope_env_to_home: bool,
    windows_mode: bool,
    macos_mode: bool,
    get_env: F,
) -> Option<ResolvedMiseBinary>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let (aliases, stem_lower, exe_names) = parse_mise_program_names(program, windows_mode)?;
    let mut tool_candidates = Vec::with_capacity(1 + aliases.len());
    tool_candidates.push(stem_lower.as_str());
    tool_candidates.extend(aliases);

    let data_dirs =
        collect_mise_data_dirs(home, scope_env_to_home, windows_mode, macos_mode, get_env);
    for data_dir in data_dirs {
        let installs_root = data_dir.join("installs");
        let Ok(canon_installs) = std::fs::canonicalize(&installs_root) else {
            continue;
        };
        if !is_safe_mise_owned_dir(&canon_installs) {
            continue;
        }
        for tool_name in &tool_candidates {
            let tool_dir = installs_root.join(tool_name);
            if let Some(resolved) =
                find_mise_exe_in_tool_dir(&canon_installs, &tool_dir, &exe_names, windows_mode)
            {
                return Some(resolved);
            }
        }
    }
    None
}

#[cfg(test)]
pub(super) fn resolve_mise_installed_binary_with<F>(
    program: &str,
    home: &Path,
    scope_env_to_home: bool,
    windows_mode: bool,
    macos_mode: bool,
    get_env: F,
) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    resolve_mise_installed_target_with(
        program,
        home,
        scope_env_to_home,
        windows_mode,
        macos_mode,
        get_env,
    )
    .map(|resolved| resolved.exe)
}

impl SafetyGuard {
    fn resolve_mise_installed_binary(&self, program: &str) -> Option<ResolvedMiseBinary> {
        resolve_mise_installed_target_with(
            program,
            &self.paths.home,
            !self.paths.is_real_home(),
            cfg!(windows),
            cfg!(target_os = "macos"),
            |var| std::env::var_os(var),
        )
    }
}
