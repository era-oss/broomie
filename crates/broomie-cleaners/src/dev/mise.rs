use std::collections::HashSet;
use std::path::PathBuf;

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, resolve_env_override_paths, scan_dev_targets};
use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_program_in_path, is_protected_cleaner_target,
    list_processes_blocking_safe, make_item_id, matching_process_pids, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global `mise` (mise-en-place) download cache and unused tool version cleaner.
pub struct MiseDevCleaner;

#[async_trait]
impl CleanerModule for MiseDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.mise".to_string(),
            name: "mise Tool & Download Caches".to_string(),
            description: "mise download archives, caches, and unused tool versions".to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, _profile: &PlatformProfile) -> SupportStatus {
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let specs = [
            DevTargetSpec {
                label: "mise Downloads Cache",
                env_overrides: &[("MISE_DATA_DIR", "downloads")],
                templates: &[
                    "$XDG_DATA_HOME/mise/downloads",
                    "~/.local/share/mise/downloads",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Downloaded toolchain archives only; installed tools are kept"),
            },
            DevTargetSpec {
                label: "mise HTTP & Metadata Cache",
                env_overrides: &[("MISE_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/mise",
                    "~/.cache/mise",
                    "~/Library/Caches/mise",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
        ];

        let mut items = scan_dev_targets(
            "dev.mise",
            CleanerCategory::DevGlobal,
            &["mise"],
            &specs,
            ctx,
            cancel,
        )
        .await?;

        if !is_program_in_path("mise") {
            return Ok(items);
        }

        let procs = list_processes_blocking_safe(ctx.inspector)?;
        let active_pids = matching_process_pids(&procs, &["mise".to_string()]);
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let prune_item = run_blocking_scan(move || {
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }

            let mut data_dirs: Vec<PathBuf> =
                resolve_env_override_paths("MISE_DATA_DIR", "", &paths.home);
            for tmpl in ["$XDG_DATA_HOME/mise", "~/.local/share/mise"] {
                if let Some(p) = paths.expand_template(tmpl) {
                    data_dirs.push(p);
                }
            }

            let mut seen = HashSet::new();
            for dir in data_dirs {
                if !seen.insert(dir.clone())
                    || !dir.is_dir()
                    || is_excluded(&dir, &excludes)
                    || is_protected_cleaner_target(&dir)
                {
                    continue;
                }
                let selected_by_default = active_pids.is_empty();
                let mut notes =
                    "Runs `mise prune --yes` to remove unreferenced tool installations".to_string();
                if !active_pids.is_empty() {
                    notes.push_str(&format!(
                        "; Active process guard: {} running process(es) detected",
                        active_pids.len()
                    ));
                }

                return Ok(Some(CleanItem {
                    id: make_item_id("dev.mise", "mise_prune"),
                    cleaner_id: "dev.mise".to_string(),
                    label: "mise Prune Unused Tool Versions".to_string(),
                    path: dir,
                    allowed_root: None,
                    size_bytes: 0,
                    file_count: 1,
                    category: CleanerCategory::DevGlobal,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::CliCommand {
                        program: "mise".to_string(),
                        args: vec!["prune".to_string(), "--yes".to_string()],
                    },
                    selected_by_default,
                    requires_elevation: None,
                    active_pids,
                    activity: None,
                    notes: Some(notes),
                }));
            }

            Ok(None::<CleanItem>)
        })
        .await?;

        if let Some(item) = prune_item {
            emit_progress(ctx, "dev.mise", item.file_count, item.size_bytes);
            items.push(item);
        }

        Ok(items)
    }
}
