use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use broomie_analyzer::{
    InstallDiffReport, InstallSnapshot, PackageOwnershipReport, capture_install_snapshot,
    default_install_trace_roots, diff_install_snapshots, inspect_package_disk_ownership,
    inspect_package_disk_ownership_from_tree,
};
use broomie_cleaners::{import_cleanerml_xml, install_validated_rule_toml};
use broomie_monitor::{
    SmartCareContextEvaluation, SmartCareSchedulePolicy, evaluate_smart_care_context,
};
use broomie_platform::path_starts_with;
use broomie_recovery::{
    ConflictPolicy, Mp4RepairReport, VaultConfig, VaultProtectOutcome, VaultPruneSummary,
    VaultRestoreOutcome, VaultSnapshotItem, VaultThinningPreview, repair_mp4_file,
    vault_preview_thinning, vault_protect_file_with_total, vault_prune_entries,
    vault_restore_entry,
};
use broomie_storage::{InstallTraceRecord, SpaceReclaimedAnalytics, VaultEntryRecord};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::BroomieError;
use crate::events::CoreEvent;

use super::{RealCoreBackend, open_storage_or_read_only};

const DEFAULT_INSTALL_TRACE_MAX_ENTRIES: usize = 250_000;

fn install_diff_to_record(report: &InstallDiffReport) -> InstallTraceRecord {
    InstallTraceRecord {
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
            .map(|entry| entry.path.to_string_lossy().into_owned())
            .collect(),
        modified_paths: report
            .modified_paths
            .iter()
            .map(|entry| entry.path.to_string_lossy().into_owned())
            .collect(),
        total_added_bytes: report.total_added_bytes,
    }
}

fn vault_record_to_item(rec: &VaultEntryRecord) -> VaultSnapshotItem {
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

fn vault_item_to_record(item: &VaultSnapshotItem) -> VaultEntryRecord {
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

fn resolve_watched_root(
    path: &Path,
    watched_root: Option<PathBuf>,
    watched_dirs: &[PathBuf],
) -> PathBuf {
    if let Some(root) = watched_root {
        return root;
    }
    let canon_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    watched_dirs
        .iter()
        .filter(|dir| {
            let canon_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| (*dir).clone());
            path_starts_with(&canon_path, &canon_dir) || path_starts_with(path, dir)
        })
        .max_by_key(|dir| dir.as_os_str().len())
        .cloned()
        .unwrap_or_else(|| {
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        })
}

fn is_inside_vault_root(vault_path: &Path, vault_root: &Path) -> bool {
    if vault_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    if !matches!(
        vault_path.components().next_back(),
        Some(std::path::Component::Normal(_))
    ) {
        return false;
    }
    let Ok(root_meta) = std::fs::symlink_metadata(vault_root) else {
        return false;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return false;
    }
    let Ok(canon_root) = std::fs::canonicalize(vault_root) else {
        return false;
    };
    match std::fs::symlink_metadata(vault_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return false;
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    let Some(parent) = vault_path.parent() else {
        return false;
    };
    let Ok(canon_parent) = std::fs::canonicalize(parent) else {
        return false;
    };
    if !path_starts_with(&canon_parent, &canon_root) {
        return false;
    }
    if let Ok(canon_path) = std::fs::canonicalize(vault_path)
        && (!path_starts_with(&canon_path, &canon_root) || canon_path == canon_root)
    {
        return false;
    }
    true
}

impl RealCoreBackend {
    fn effective_vault_config(&self) -> VaultConfig {
        let mut vault_cfg = self.read_config().vault_config;
        if vault_cfg.vault_root.as_os_str().is_empty() {
            vault_cfg.vault_root = self.paths.data_dir.join("vault");
        }
        vault_cfg
    }

    pub(super) async fn cmd_capture_install_baseline(
        &self,
        label: String,
        roots: Option<Vec<PathBuf>>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let resolved_roots = roots.unwrap_or_else(|| default_install_trace_roots(&self.paths));
        let cancel_bg = cancel.clone();
        let snapshot = tokio::task::spawn_blocking(move || {
            capture_install_snapshot(
                &label,
                &resolved_roots,
                DEFAULT_INSTALL_TRACE_MAX_ENTRIES,
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("capture install baseline join error: {e}")))??;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::InstallBaselineReady(Box::new(snapshot))).await;
        Ok(())
    }

    pub(super) async fn cmd_diff_and_save_install_trace(
        &self,
        app_name: String,
        before: InstallSnapshot,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let storage = self.storage_arc();
        let cancel_bg = cancel.clone();
        let report =
            tokio::task::spawn_blocking(move || -> Result<InstallDiffReport, BroomieError> {
                let after = capture_install_snapshot(
                    &before.label,
                    &before.roots,
                    DEFAULT_INSTALL_TRACE_MAX_ENTRIES,
                    &cancel_bg,
                )?;
                let report = diff_install_snapshots(&app_name, &before, &after);
                if let Some(db) = storage {
                    db.save_install_trace(&install_diff_to_record(&report))?;
                }
                Ok(report)
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("diff and save install trace join error: {e}"))
            })??;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::InstallDiffReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_list_install_traces(
        &self,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let records = tokio::task::spawn_blocking(
            move || -> Result<Vec<InstallTraceRecord>, BroomieError> {
                let Some(db) = open_storage_or_read_only(existing_storage, &db_path, &blocked)?
                else {
                    return Ok(Vec::new());
                };
                Ok(db.list_install_traces(limit)?)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("list install traces join error: {e}")))??;

        Self::emit(&events, CoreEvent::InstallTracesReady(records)).await;
        Ok(())
    }

    pub(super) async fn cmd_delete_install_trace(
        &self,
        id: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let storage = self.storage.clone();
        let id_bg = id.clone();
        let deleted = tokio::task::spawn_blocking(move || -> Result<bool, BroomieError> {
            let Some(db) = storage else {
                return Ok(false);
            };
            Ok(db.delete_install_trace(&id_bg)?)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("delete install trace join error: {e}")))??;

        Self::emit(&events, CoreEvent::InstallTraceDeleted { id, deleted }).await;
        Ok(())
    }

    pub(super) async fn cmd_protect_file_in_vault(
        &self,
        path: PathBuf,
        watched_root: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let db = self.storage.clone().ok_or_else(|| {
            BroomieError::Other("storage database is unavailable for recovery vault".to_string())
        })?;
        let vault_cfg = self.effective_vault_config();
        let resolved_root = resolve_watched_root(&path, watched_root, &vault_cfg.watched_dirs);

        let outcome =
            tokio::task::spawn_blocking(move || -> Result<VaultProtectOutcome, BroomieError> {
                let existing_total_bytes = db.sum_vault_bytes()?;
                let src_size = std::fs::symlink_metadata(&path)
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
                                break recs.iter().map(vault_record_to_item).collect();
                            }
                            limit = limit.saturating_mul(4);
                        }
                    } else {
                        Vec::new()
                    };

                let res = vault_protect_file_with_total(
                    &path,
                    &resolved_root,
                    &vault_cfg,
                    existing_total_bytes,
                    &eviction_candidates,
                )?;

                for evicted_id in &res.evicted_ids {
                    db.delete_vault_entry(evicted_id)?;
                }
                db.insert_vault_entry(&vault_item_to_record(&res.outcome.entry))?;

                Ok(res.outcome)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("protect file in vault join error: {e}")))??;

        Self::emit(&events, CoreEvent::VaultProtected(Box::new(outcome))).await;
        Ok(())
    }

    pub(super) async fn cmd_list_vault_entries(
        &self,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let entries =
            tokio::task::spawn_blocking(move || -> Result<Vec<VaultEntryRecord>, BroomieError> {
                let Some(db) = open_storage_or_read_only(existing_storage, &db_path, &blocked)?
                else {
                    return Ok(Vec::new());
                };
                Ok(db.list_vault_entries(limit)?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("list vault entries join error: {e}")))??;

        Self::emit(&events, CoreEvent::VaultEntriesReady(entries)).await;
        Ok(())
    }

    pub(super) async fn cmd_restore_vault_entry(
        &self,
        entry_id: String,
        dest_override: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let guard = self.guard.clone();

        let outcome =
            tokio::task::spawn_blocking(move || -> Result<VaultRestoreOutcome, BroomieError> {
                let db = open_storage_or_read_only(existing_storage, &db_path, &blocked)?
                    .ok_or_else(|| {
                        BroomieError::NotFound(format!("vault entry `{entry_id}` not found"))
                    })?;
                let rec = db.get_vault_entry(&entry_id)?.ok_or_else(|| {
                    BroomieError::NotFound(format!("vault entry `{entry_id}` not found"))
                })?;
                let item = vault_record_to_item(&rec);
                let target = dest_override.as_deref().unwrap_or(&item.original_path);
                guard.validate_recovery_target(target)?;
                let forbidden = guard.recovery_forbidden_prefixes();
                Ok(vault_restore_entry(
                    &item,
                    dest_override.as_deref(),
                    conflict_policy,
                    dry_run,
                    &forbidden,
                )?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("restore vault entry join error: {e}")))??;

        Self::emit(&events, CoreEvent::VaultRestored(Box::new(outcome))).await;
        Ok(())
    }

    pub(super) async fn cmd_prune_vault_expired(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let vault_cfg = self.effective_vault_config();
        let storage = self.storage.clone();
        let pre_mutation_guard = self.pre_mutation_guard();

        let summary =
            tokio::task::spawn_blocking(move || -> Result<VaultPruneSummary, BroomieError> {
                let mut removed_count = 0usize;
                let mut freed_bytes = 0u64;

                if let Some(db) = storage {
                    let items: Vec<VaultSnapshotItem> = db
                        .list_vault_entries(usize::MAX)?
                        .iter()
                        .map(vault_record_to_item)
                        .collect();
                    let (_kept, evicted) =
                        vault_prune_entries(&items, Utc::now(), vault_cfg.max_total_bytes);

                    for item in evicted {
                        if is_inside_vault_root(&item.vault_path, &vault_cfg.vault_root)
                            && let Err(err) = std::fs::remove_file(&item.vault_path)
                            && err.kind() != ErrorKind::NotFound
                        {
                            return Err(BroomieError::Io(err));
                        }
                        db.delete_vault_entry(&item.id)?;
                        removed_count += 1;
                        freed_bytes = freed_bytes.saturating_add(item.size_bytes);
                    }
                }

                match pre_mutation_guard.prune_stale_vault() {
                    Ok(pm_report) => {
                        if !pm_report.errors.is_empty() {
                            tracing::warn!(
                                errors = ?pm_report.errors,
                                "pre-mutation vault prune reported partial errors during PruneVaultExpired"
                            );
                        }
                        removed_count = removed_count.saturating_add(pm_report.pruned_ids.len());
                        freed_bytes = freed_bytes.saturating_add(pm_report.freed_bytes);
                    }
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            "pre-mutation vault prune failed during PruneVaultExpired command"
                        );
                    }
                }

                Ok(VaultPruneSummary {
                    removed_count,
                    freed_bytes,
                })
            })
            .await
            .map_err(|e| BroomieError::Other(format!("prune vault expired join error: {e}")))??;

        Self::emit(&events, CoreEvent::VaultPruned(summary)).await;
        Ok(())
    }

    pub(super) async fn cmd_preview_vault_thinning(
        &self,
        incoming_bytes: u64,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let vault_cfg = self.effective_vault_config();
        let storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();

        let preview =
            tokio::task::spawn_blocking(move || -> Result<VaultThinningPreview, BroomieError> {
                let items: Vec<VaultSnapshotItem> =
                    if let Some(db) = open_storage_or_read_only(storage, &db_path, &blocked)? {
                        db.list_vault_entries(usize::MAX)?
                            .iter()
                            .map(vault_record_to_item)
                            .collect()
                    } else {
                        Vec::new()
                    };
                Ok(vault_preview_thinning(
                    &items,
                    Utc::now(),
                    vault_cfg.max_total_bytes,
                    incoming_bytes,
                ))
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("preview vault thinning join error: {e}"))
            })??;

        Self::emit(
            &events,
            CoreEvent::VaultThinningPreviewReady(Box::new(preview)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_repair_mp4_with_reference(
        &self,
        broken_path: PathBuf,
        reference_path: PathBuf,
        output_path: PathBuf,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let guard = self.guard.clone();
        let report =
            tokio::task::spawn_blocking(move || -> Result<Mp4RepairReport, BroomieError> {
                guard.validate_recovery_target(&output_path)?;
                let forbidden = guard.recovery_forbidden_prefixes();
                Ok(repair_mp4_file(
                    &broken_path,
                    &reference_path,
                    &output_path,
                    dry_run,
                    &forbidden,
                )?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("repair mp4 join error: {e}")))??;

        Self::emit(&events, CoreEvent::Mp4RepairCompleted(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_get_space_reclaimed_analytics(
        &self,
        days: i64,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let analytics = tokio::task::spawn_blocking(
            move || -> Result<SpaceReclaimedAnalytics, BroomieError> {
                let Some(db) = open_storage_or_read_only(existing_storage, &db_path, &blocked)?
                else {
                    return Ok(SpaceReclaimedAnalytics {
                        days,
                        ..SpaceReclaimedAnalytics::default()
                    });
                };
                Ok(db.reclaimed_space_analytics(days)?)
            },
        )
        .await
        .map_err(|e| {
            BroomieError::Other(format!("get space reclaimed analytics join error: {e}"))
        })??;

        Self::emit(
            &events,
            CoreEvent::SpaceReclaimedAnalyticsReady(Box::new(analytics)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_evaluate_smart_care_context(
        &self,
        policy_override: Option<SmartCareSchedulePolicy>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let policy = policy_override.unwrap_or_else(|| self.read_config().smart_care_schedule);
        let inspector = self.inspector.clone();
        let evaluation: SmartCareContextEvaluation = tokio::task::spawn_blocking(move || {
            evaluate_smart_care_context(&policy, inspector.as_ref())
        })
        .await
        .map_err(|e| BroomieError::Other(format!("evaluate smart care context join error: {e}")))?;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(
            &events,
            CoreEvent::SmartCareContextReady(Box::new(evaluation)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_import_cleaner_ml_xml(
        &self,
        source_label: String,
        xml: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let report = tokio::task::spawn_blocking(move || import_cleanerml_xml(&source_label, &xml))
            .await
            .map_err(|e| BroomieError::Other(format!("import cleanerml xml join error: {e}")))?;

        Self::emit(&events, CoreEvent::CleanerMlImported(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_install_community_rule_pack(
        &self,
        filename: String,
        raw_toml: String,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let (path, rule, warnings) = tokio::task::spawn_blocking(move || {
            install_validated_rule_toml(&paths, &filename, &raw_toml, dry_run)
        })
        .await
        .map_err(|e| {
            BroomieError::Other(format!("install community rule pack join error: {e}"))
        })??;

        Self::emit(
            &events,
            CoreEvent::CommunityRuleInstalled {
                path,
                rule_id: rule.id,
                warnings,
                dry_run,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_package_disk_ownership(
        &self,
        root: PathBuf,
        max_files: usize,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cached_tree = self
            .last_disk_tree
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|t| t.path == root)
            .cloned();
        let cancel_bg = cancel.clone();
        let report: PackageOwnershipReport = tokio::task::spawn_blocking(move || {
            if let Some(tree) = cached_tree {
                inspect_package_disk_ownership_from_tree(&tree, max_files, &cancel_bg)
            } else {
                inspect_package_disk_ownership(&root, max_files, &cancel_bg)
            }
        })
        .await
        .map_err(|e| {
            BroomieError::Other(format!("inspect package disk ownership join error: {e}"))
        })??;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::PackageOwnershipReady(Box::new(report))).await;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn is_inside_vault_root_rejects_parent_traversal_and_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let vault_root = tmp.path().join("vault");
        let outside_dir = tmp.path().join("outside");
        std::fs::create_dir_all(&vault_root).expect("mkdir vault");
        std::fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let real_blob = vault_root.join("blob.bin");
        let outside_file = outside_dir.join("secret.txt");
        std::fs::write(&real_blob, b"vault").expect("write blob");
        std::fs::write(&outside_file, b"secret").expect("write outside");

        assert!(is_inside_vault_root(&real_blob, &vault_root));

        let traversal = vault_root.join("..").join("outside").join("secret.txt");
        assert!(
            !is_inside_vault_root(&traversal, &vault_root),
            "lexical prefix with '..' must be rejected"
        );

        #[cfg(unix)]
        {
            let link_file = vault_root.join("escape_link.bin");
            std::os::unix::fs::symlink(&outside_file, &link_file).expect("symlink file");
            assert!(
                !is_inside_vault_root(&link_file, &vault_root),
                "symlink inside vault_root must be rejected"
            );

            let link_dir = vault_root.join("escape_dir");
            std::os::unix::fs::symlink(&outside_dir, &link_dir).expect("symlink dir");
            assert!(
                !is_inside_vault_root(&link_dir.join("secret.txt"), &vault_root),
                "file behind symlinked subdirectory must be rejected"
            );
        }
    }
}
