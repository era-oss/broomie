use super::*;

impl RealCoreBackend {
    pub(in crate::engine) async fn cmd_deduplicate_worktree_reflinks(
        &self,
        repo_root: Option<PathBuf>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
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

    pub(in crate::engine) async fn create_signed_cleanup_proposal_internal(
        &self,
        profile: ScanProfile,
        deletion_mode: DeletionMode,
        summary: String,
        persist: bool,
        cancel: &CancellationToken,
    ) -> Result<SignedCleanupProposal, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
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
                .scan_all(&ctx, &effective_filter, cancel)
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

        Ok(proposal)
    }

    pub(in crate::engine) async fn cmd_propose_signed_cleanup_plan(
        &self,
        profile: ScanProfile,
        deletion_mode: DeletionMode,
        summary: String,
        persist: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let proposal = self
            .create_signed_cleanup_proposal_internal(
                profile,
                deletion_mode,
                summary,
                persist,
                &cancel,
            )
            .await?;

        Self::emit(
            &events,
            CoreEvent::SignedCleanupProposalReady(Box::new(proposal)),
        )
        .await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_verify_signed_cleanup_proposal(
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

    pub(in crate::engine) async fn cmd_apply_signed_cleanup_proposal(
        &self,
        proposal_hash: String,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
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
}
