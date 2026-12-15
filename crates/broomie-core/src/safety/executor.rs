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
                            Err(err)
                                if is_cli_tool_unavailable(&err)
                                    && cli_command_supports_safe_dir_fallback(
                                        item, program, args,
                                    ) =>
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
                                    Err(fallback_err) => Err(fallback_err),
                                }
                            }
                            Err(err) => Err(sanitize_cli_shim_error(program, err)),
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
                record_safety_violation(item, audit_mode_label, err, batch, first_safety_violation);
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
            if !canon_parent.starts_with(&canon_root) {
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
