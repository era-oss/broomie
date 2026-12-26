use std::collections::HashSet;
use std::path::PathBuf;

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, resolve_env_override_paths};
use crate::error::CleanerError;
use crate::fs_util::{
    PreparedServiceWorkingDirs, active_service_working_dir_or_cloud_mount_reason_prepared,
    collect_active_service_working_dirs, expand_glob_path_with_cancel, is_excluded,
    is_protected_cleaner_target, list_processes_blocking_safe, make_item_id, matching_process_pids,
    measure_dir_if_safe_for_clean_with_progress, merge_whitelist_excludes, run_blocking_scan,
    shared_protected_scan_context,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, CleanerProgress,
    RiskLevel, ScanContext,
};

/// Global Node.js & JS/TS ecosystem cache cleaner (npm, pnpm, yarn, bun, deno, nx, turbo,
/// playwright, puppeteer, cypress).
pub struct NodeDevCleaner;

#[async_trait]
impl CleanerModule for NodeDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.nodejs".to_string(),
            name: "Node.js, Bun & Deno Caches".to_string(),
            description: "npm, pnpm, yarn, bun, Deno, Nx, Turborepo, Playwright, Puppeteer, and Cypress caches"
                .to_string(),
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
        let node_specs = [
            DevTargetSpec {
                label: "npm Cache",
                env_overrides: &[("npm_config_cache", "")],
                templates: &[
                    "~/.npm/_cacache",
                    "~/.npm/_logs",
                    "%LOCALAPPDATA%/npm-cache",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "pnpm Store Cache",
                env_overrides: &[("PNPM_HOME", "store")],
                templates: &[
                    "$XDG_DATA_HOME/pnpm/store",
                    "$XDG_CACHE_HOME/pnpm",
                    "~/.cache/pnpm",
                    "~/Library/pnpm/store",
                    "%LOCALAPPDATA%/pnpm/store",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("Shared content-addressable pnpm package store"),
            },
            DevTargetSpec {
                label: "Yarn Cache",
                env_overrides: &[("YARN_CACHE_FOLDER", "")],
                templates: &[
                    "$XDG_CACHE_HOME/yarn",
                    "~/.cache/yarn",
                    "~/Library/Caches/Yarn",
                    "%LOCALAPPDATA%/Yarn/Cache",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Yarn v1 cache only; Yarn Berry (~/.yarn/berry/cache) is preserved"),
            },
            DevTargetSpec {
                label: "Corepack Cache",
                env_overrides: &[("COREPACK_HOME", "")],
                templates: &[
                    "$XDG_CACHE_HOME/node/corepack",
                    "~/.cache/node/corepack",
                    "~/Library/Caches/node/corepack",
                    "%LOCALAPPDATA%/node/corepack",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Nx Global Cache",
                env_overrides: &[],
                templates: &[
                    "~/.nx/cache",
                    "~/.nx/workspace-data",
                    "$XDG_CACHE_HOME/nx",
                    "~/.cache/nx",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Bun Install Cache",
                env_overrides: &[("BUN_INSTALL_CACHE_DIR", "")],
                templates: &[
                    "~/.bun/install/cache",
                    "$XDG_CACHE_HOME/.bun/install/cache",
                    "~/.cache/.bun/install/cache",
                    "$XDG_CACHE_HOME/bun",
                    "~/.cache/bun",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Turborepo Cache",
                env_overrides: &[("TURBO_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/turbo",
                    "~/.cache/turbo",
                    "~/Library/Caches/turbo",
                    "%LOCALAPPDATA%/turbo",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Local Turborepo remote/task artifact cache"),
            },
            DevTargetSpec {
                label: "Deno Cache",
                env_overrides: &[("DENO_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/deno",
                    "~/.cache/deno",
                    "~/Library/Caches/deno",
                    "%LOCALAPPDATA%/deno",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Deno compiled module & dependency cache"),
            },
        ];

        let browser_specs = [
            DevTargetSpec {
                label: "Playwright Browser Binaries",
                env_overrides: &[("PLAYWRIGHT_BROWSERS_PATH", "")],
                templates: &[
                    "$XDG_CACHE_HOME/ms-playwright",
                    "~/.cache/ms-playwright",
                    "~/Library/Caches/ms-playwright",
                    "%LOCALAPPDATA%/ms-playwright",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("Large browser binaries; re-download via npx playwright install"),
            },
            DevTargetSpec {
                label: "Puppeteer Browser Cache",
                env_overrides: &[("PUPPETEER_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/puppeteer",
                    "~/.cache/puppeteer",
                    "~/Library/Caches/puppeteer",
                    "%USERPROFILE%/.cache/puppeteer",
                    "%LOCALAPPDATA%/puppeteer",
                ],
                risk: RiskLevel::Moderate,
                notes: Some(
                    "Downloaded Puppeteer headless browser binaries; re-downloaded on demand",
                ),
            },
            DevTargetSpec {
                label: "Cypress Binary Cache",
                env_overrides: &[("CYPRESS_CACHE_FOLDER", "")],
                templates: &[
                    "$XDG_CACHE_HOME/Cypress",
                    "~/.cache/Cypress",
                    "~/Library/Caches/Cypress",
                    "%LOCALAPPDATA%/Cypress/Cache",
                ],
                risk: RiskLevel::Moderate,
                notes: None,
            },
        ];

        let node_procs: Vec<String> = [
            "npm", "pnpm", "yarn", "bun", "corepack", "nx", "turbo", "deno",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let browser_procs: Vec<String> = [
            "playwright",
            "puppeteer",
            "chrome-headless",
            "headless_shell",
            "cypress",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();

        let all_procs = list_processes_blocking_safe(ctx.inspector)?;
        let node_active_pids = matching_process_pids(&all_procs, &node_procs);
        let browser_active_pids = matching_process_pids(&all_procs, &browser_procs);

        let paths = ctx.paths.clone();
        let excludes = merge_whitelist_excludes(ctx.paths, ctx.excludes);
        let active_service_dirs =
            PreparedServiceWorkingDirs::new(&collect_active_service_working_dirs(ctx.paths));
        let progress_tx = ctx.progress_tx.clone();
        let cancel_bg = cancel.clone();

        struct OwnedNodeSpec {
            label: String,
            env_overrides: Vec<(String, String)>,
            templates: Vec<String>,
            risk: RiskLevel,
            notes: Option<String>,
            is_browser: bool,
        }

        let mut owned_specs = Vec::with_capacity(node_specs.len() + browser_specs.len());
        for (spec, is_browser) in node_specs
            .iter()
            .map(|s| (s, false))
            .chain(browser_specs.iter().map(|s| (s, true)))
        {
            owned_specs.push(OwnedNodeSpec {
                label: spec.label.to_string(),
                env_overrides: spec
                    .env_overrides
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
                templates: spec.templates.iter().map(|t| (*t).to_string()).collect(),
                risk: spec.risk,
                notes: spec.notes.map(str::to_string),
                is_browser,
            });
        }

        run_blocking_scan(move || {
            let protected_ctx = shared_protected_scan_context(&paths);
            let mut seen = HashSet::new();
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for spec in &owned_specs {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }

                let (active_pids, proc_names) = if spec.is_browser {
                    (&browser_active_pids, &browser_procs)
                } else {
                    (&node_active_pids, &node_procs)
                };

                let mut candidate_roots: Vec<PathBuf> = Vec::new();
                for (var_name, subpath) in &spec.env_overrides {
                    candidate_roots.extend(resolve_env_override_paths(
                        var_name,
                        subpath,
                        &paths.home,
                    ));
                }
                for template in &spec.templates {
                    let Some(expanded) = paths.expand_template(template) else {
                        continue;
                    };
                    candidate_roots.extend(expand_glob_path_with_cancel(&expanded, &cancel_bg)?);
                }

                for path in candidate_roots {
                    if cancel_bg.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }
                    if !seen.insert(path.clone()) {
                        continue;
                    }
                    if is_excluded(&path, &excludes) || is_protected_cleaner_target(&path) {
                        continue;
                    }

                    let Some((size_bytes, file_count)) =
                        measure_dir_if_safe_for_clean_with_progress(
                            &path,
                            &protected_ctx,
                            &cancel_bg,
                            |df, db| {
                                if df == 0 && db == 0 {
                                    return;
                                }
                                total_files = total_files.saturating_add(df);
                                total_bytes = total_bytes.saturating_add(db);
                                if let Some(tx) = &progress_tx {
                                    match tx.try_send(CleanerProgress {
                                        module_id: "dev.nodejs".to_string(),
                                        scanned_files: total_files,
                                        found_bytes: total_bytes,
                                    }) {
                                        Ok(()) => {}
                                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                            tracing::trace!(
                                                "dropped dev.nodejs progress: queue full"
                                            );
                                        }
                                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                            tracing::trace!("progress receiver dropped");
                                        }
                                    }
                                }
                            },
                        )?
                    else {
                        continue;
                    };
                    if size_bytes == 0 && file_count == 0 {
                        continue;
                    }

                    let mole_guard_note = active_service_working_dir_or_cloud_mount_reason_prepared(
                        &path,
                        &active_service_dirs,
                    );
                    let selected_by_default = active_pids.is_empty()
                        && mole_guard_note.is_none()
                        && spec.risk == RiskLevel::Safe;
                    let mut notes = spec.notes.clone();
                    if !active_pids.is_empty() {
                        let guard_note = format!(
                            "Active process guard: {} running process(es) detected",
                            active_pids.len()
                        );
                        notes = Some(match notes {
                            Some(existing) => format!("{existing}; {guard_note}"),
                            None => guard_note,
                        });
                    }
                    if let Some(guard_note) = mole_guard_note {
                        notes = Some(match notes {
                            Some(existing) => format!("{existing}; {guard_note}"),
                            None => guard_note,
                        });
                    }

                    let allowed_root = path.parent().map(PathBuf::from);
                    items.push(CleanItem {
                        id: make_item_id("dev.nodejs", &path.to_string_lossy()),
                        cleaner_id: "dev.nodejs".to_string(),
                        label: spec.label.clone(),
                        path,
                        allowed_root,
                        size_bytes,
                        file_count,
                        category: CleanerCategory::DevGlobal,
                        risk: spec.risk,
                        method: CleanMethod::FileDelete,
                        selected_by_default,
                        requires_elevation: None,
                        active_pids: active_pids.clone(),
                        activity: None,
                        guard_process_names: proc_names.clone(),
                        guard_app_label: Some(spec.label.clone()),
                        notes,
                    });
                }
            }

            Ok(items)
        })
        .await
    }
}
