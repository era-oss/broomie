use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use async_trait::async_trait;
use broomie_platform::{
    PlatformProfile, ProcessInfo, SupportStatus, collect_mount_points_under,
    is_container_or_vm_storage_path, is_read_only_filesystem, path_device_id,
};
use chrono::{DateTime, Utc};
use jwalk::WalkDirGeneric;
use rayon::prelude::*;
use tokio_util::sync::CancellationToken;

use crate::dev::git_hygiene::{GitDirtyContext, find_enclosing_git_root, inspect_git_dirty_root};
use crate::dev::go::has_go_cache_readme_signature;
use crate::dev::rust::{DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS, measure_target_and_sweep_items};
use crate::error::CleanerError;
use crate::fs_util::{
    PreparedServiceWorkingDirs, active_service_working_dir_or_cloud_mount_reason_prepared,
    collect_active_service_working_dirs, is_excluded, is_protected_cleaner_target,
    list_processes_blocking_safe, make_item_id, measure_dir_if_safe_for_clean_with_progress,
    measure_path_with_progress, merge_whitelist_excludes, normalize_proc_token, run_blocking_scan,
    shared_protected_scan_context,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, CleanerProgress,
    ProjectActivityStatus, RiskLevel, ScanContext,
};

const CACHEDIR_TAG_PREFIX: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Standard relative roots under `$HOME` where coding agents and orchestrators store worktrees.
pub const AGENT_WORKTREE_ROOTS: &[&str] = &[
    ".claude/worktrees",
    ".codex/worktrees",
    ".cursor/worktrees",
    "conductor/workspaces",
    ".superset/worktrees",
    ".claude-squad/worktrees",
    ".local/share/opencode/worktree",
    ".local/share/vibe-kanban/worktrees",
    ".cline/worktrees",
    "gt",
];

const PRUNED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".cache",
    ".local",
    "Library",
    "AppData",
    ".Trash",
    "Trash",
    ".ssh",
    ".gnupg",
    ".aws",
    ".cargo",
    ".rustup",
    ".npm",
    ".pnpm",
    ".yarn",
    ".bun",
    ".docker",
    ".ollama",
    ".mozilla",
    ".thunderbird",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".turbo",
    ".vite",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".moon",
    ".nx",
    ".zig-cache",
    "zig-out",
    ".terragrunt-cache",
    ".dart_tool",
    ".angular",
    ".svelte-kit",
    ".astro",
    ".gocache",
];

const BUILD_PROCESS_NAMES: &[&str] = &[
    "cargo",
    "rustc",
    "rust-analyzer",
    "clippy-driver",
    "sccache",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "vite",
    "turbo",
    "next-server",
    "tsc",
    "esbuild",
    "webpack",
    "moon",
    "nx",
    "ng",
    "python",
    "python3",
    "pytest",
    "mypy",
    "ruff",
    "uv",
    "poetry",
    "pip",
    "pip3",
    "java",
    "javac",
    "gradle",
    "gradlew",
    "mvn",
    "dotnet",
    "composer",
    "php",
    "go",
    "gopls",
    "zig",
    "dart",
    "flutter",
    "terragrunt",
    "terraform",
    "ccache",
    "clang",
    "gcc",
    "make",
    "cmake",
    "ninja",
    "bazel",
    "mix",
    "beam.smp",
    "stack",
    "cabal",
    "ghc",
    "swift",
    "godot",
    "godot4",
    "unity",
    "unityeditor",
    "unrealeditor",
    "ue4editor",
    "ue5editor",
    "unrealbuildtool",
];

#[derive(Debug, Clone)]
struct DetectedArtifact {
    project_dir: PathBuf,
    artifact_path: PathBuf,
    label: String,
    risk: RiskLevel,
    manifest_paths: Vec<PathBuf>,
    is_rust_target: bool,
    is_cachedir_tag: bool,
}

/// Single-pass parallel `$HOME` project artifact scanner (`jwalk` + `rayon`).
pub struct HomeProjectScanner {
    root_override: Option<PathBuf>,
}

impl Default for HomeProjectScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl HomeProjectScanner {
    /// Creates a scanner that walks `ctx.paths.home`.
    pub fn new() -> Self {
        Self {
            root_override: None,
        }
    }

    /// Creates a scanner rooted at `root` (primarily for deterministic tests).
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self {
            root_override: Some(root.into()),
        }
    }
}

#[async_trait]
impl CleanerModule for HomeProjectScanner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.projects".to_string(),
            name: "Project Build & Dependency Artifacts".to_string(),
            description:
                "Single-pass $HOME scan for Cargo target/, node_modules/, .venv/, build/, and vendor/"
                    .to_string(),
            category: CleanerCategory::DevProject,
            risk: RiskLevel::Moderate,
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
        if !ctx.scan_home_projects && self.root_override.is_none() {
            return Ok(Vec::new());
        }

        let scan_root = self
            .root_override
            .clone()
            .unwrap_or_else(|| ctx.paths.home.clone());
        if !is_real_dir(&scan_root) || is_read_only_filesystem(&scan_root) {
            return Ok(Vec::new());
        }

        let home_dir = ctx.paths.home.clone();
        let processes = list_processes_blocking_safe(ctx.inspector)?;
        let excludes = merge_whitelist_excludes(ctx.paths, ctx.excludes);
        let active_service_dirs =
            PreparedServiceWorkingDirs::new(&collect_active_service_working_dirs(ctx.paths));
        let protected_ctx = shared_protected_scan_context(ctx.paths);
        let idle_threshold = ctx.idle_days_threshold;
        let include_recent = ctx.include_recent_projects;
        let sweep_days_override = crate::registry::current_sweep_days_override();
        let progress_tx = ctx.progress_tx.clone();
        let cancel_bg = cancel.clone();

        let scan_root_for_cache = scan_root.clone();
        let (items, discovered_git_repos) = run_blocking_scan(move || {
            let (mut artifacts, git_repos) = collect_project_artifacts_and_git_repos(
                &scan_root,
                Some(&home_dir),
                &excludes,
                &cancel_bg,
            )?;

            for wt_rel in AGENT_WORKTREE_ROOTS {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let wt_root = scan_root.join(wt_rel);
                if is_real_dir(&wt_root)
                    && !is_excluded(&wt_root, &excludes)
                    && !is_read_only_filesystem(&wt_root)
                {
                    artifacts.extend(collect_project_artifacts(
                        &wt_root,
                        Some(&home_dir),
                        &excludes,
                        &cancel_bg,
                    )?);
                }
            }

            let mut seen_artifacts = HashSet::new();
            artifacts.retain(|a| {
                !is_protected_cleaner_target(&a.artifact_path)
                    && !is_container_or_vm_storage_path(&a.artifact_path, Some(&home_dir))
                    && !is_read_only_filesystem(&a.artifact_path)
                    && seen_artifacts.insert(a.artifact_path.clone())
            });

            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }

            let unique_project_dirs: Vec<PathBuf> = artifacts
                .iter()
                .map(|a| a.project_dir.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            let project_to_git_root: HashMap<PathBuf, PathBuf> = unique_project_dirs
                .into_iter()
                .filter_map(|dir| {
                    find_enclosing_git_root(&dir, &scan_root).map(|git_root| (dir, git_root))
                })
                .collect();
            let unique_git_roots: Vec<PathBuf> = project_to_git_root
                .values()
                .cloned()
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            let git_dirty_by_root: HashMap<PathBuf, GitDirtyContext> = unique_git_roots
                .into_par_iter()
                .filter_map(|git_root| {
                    if cancel_bg.is_cancelled() {
                        return None;
                    }
                    Some((git_root.clone(), inspect_git_dirty_root(&git_root)))
                })
                .collect();
            let git_dirty_by_project: HashMap<PathBuf, &GitDirtyContext> = project_to_git_root
                .iter()
                .filter_map(|(proj, root)| {
                    git_dirty_by_root.get(root).map(|ctx| (proj.clone(), ctx))
                })
                .collect();

            let scanned_files_counter = Arc::new(AtomicU64::new(0));
            let found_bytes_counter = Arc::new(AtomicU64::new(0));
            let now = Utc::now();

            let results: Vec<Result<Vec<CleanItem>, CleanerError>> = artifacts
                .into_par_iter()
                .map(|art| {
                    if cancel_bg.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }

                    let active_pids =
                        find_active_build_pids(&processes, &art.project_dir, &scan_root);
                    let idle_days_opt = compute_idle_days(
                        now,
                        &art.project_dir,
                        &art.artifact_path,
                        &art.manifest_paths,
                    );
                    let git_dirty = git_dirty_by_project.get(&art.project_dir).copied();

                    let (mut activity, mut selected_by_default, mut notes) = if !active_pids.is_empty() {
                        (
                            ProjectActivityStatus::Active {
                                pids: active_pids.clone(),
                            },
                            false,
                            Some(format!(
                                "Active build process detected (PIDs: {:?})",
                                active_pids
                            )),
                        )
                    } else if let Some(idle_days) = idle_days_opt {
                        if idle_days > idle_threshold {
                            (
                                ProjectActivityStatus::Stale { idle_days },
                                true,
                                Some(format!(
                                    "Stale project artifact (idle {idle_days}d > {idle_threshold}d threshold)"
                                )),
                            )
                        } else {
                            (
                                ProjectActivityStatus::Recent { idle_days },
                                include_recent,
                                Some(format!(
                                    "Recent project artifact (idle {idle_days}d <= {idle_threshold}d threshold)"
                                )),
                            )
                        }
                    } else {
                        (
                            ProjectActivityStatus::Recent { idle_days: 0 },
                            false,
                            Some(
                                "Idle age indeterminate (traversal hit entry or permission limit); protected from auto-selection"
                                    .to_string(),
                            ),
                        )
                    };

                    let mut git_dirty_note: Option<String> = None;
                    if let Some(dirty_ctx) = git_dirty
                        && dirty_ctx.is_dirty
                    {
                        selected_by_default = false;
                        let branch_str = dirty_ctx
                            .branch
                            .as_deref()
                            .map(|b| format!(" on branch '{b}'"))
                            .unwrap_or_default();
                        let badge = format!(
                            "Git dirty ({} uncommitted change(s), {} untracked{branch_str}); protected from auto-selection",
                            dirty_ctx.dirty_count, dirty_ctx.untracked_count
                        );
                        notes = Some(match notes {
                            Some(existing) => format!("{existing}; {badge}"),
                            None => badge.clone(),
                        });
                        git_dirty_note = Some(badge);
                    }

                    if art.risk == RiskLevel::Caution {
                        selected_by_default = false;
                        notes = Some(match notes {
                            Some(existing) => {
                                format!("{existing}; Caution: manual review required before removing")
                            }
                            None => "Caution: manual review required before removing".to_string(),
                        });
                    }

                    let mole_guard_note = active_service_working_dir_or_cloud_mount_reason_prepared(
                        &art.project_dir,
                        &active_service_dirs,
                    )
                    .or_else(|| {
                        active_service_working_dir_or_cloud_mount_reason_prepared(
                            &art.artifact_path,
                            &active_service_dirs,
                        )
                    });
                    if let Some(guard_note) = &mole_guard_note {
                        selected_by_default = false;
                        notes = Some(match notes {
                            Some(existing) => format!("{existing}; {guard_note}"),
                            None => guard_note.clone(),
                        });
                    }

                    let cargo_locked = art.is_rust_target
                        && crate::dev::rust::is_cargo_lock_actively_locked(
                            &art.artifact_path.join(".cargo-lock"),
                        );
                    if cargo_locked {
                        selected_by_default = false;
                        activity = ProjectActivityStatus::Active {
                            pids: active_pids.clone(),
                        };
                        notes = Some(match notes {
                            Some(existing) => {
                                format!("{existing}; Active Cargo build lock (.cargo-lock)")
                            }
                            None => "Active Cargo build lock (.cargo-lock)".to_string(),
                        });
                    }

                    let collect_sweep = !selected_by_default || sweep_days_override.is_some();
                    let sweep_max_age_days =
                        sweep_days_override.unwrap_or(DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS);
                    let (size_bytes, file_count, sweep_items) = if art.is_rust_target {
                        let (sb, fc, sweep) = measure_target_and_sweep_items(
                            &art.project_dir,
                            &art.artifact_path,
                            collect_sweep,
                            sweep_max_age_days,
                            &cancel_bg,
                        )?;
                        if sb > 0 || fc > 0 {
                            let total_files = scanned_files_counter
                                .fetch_add(fc, Ordering::Relaxed)
                                .saturating_add(fc);
                            let total_bytes = found_bytes_counter
                                .fetch_add(sb, Ordering::Relaxed)
                                .saturating_add(sb);
                            if let Some(tx) = &progress_tx {
                                match tx.try_send(CleanerProgress {
                                    module_id: "dev.projects".to_string(),
                                    scanned_files: total_files,
                                    found_bytes: total_bytes,
                                }) {
                                    Ok(()) => {}
                                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                        tracing::trace!("dropped dev.projects progress: queue full");
                                    }
                                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                        tracing::trace!("progress receiver dropped");
                                    }
                                }
                            }
                        }
                        (sb, fc, sweep)
                    } else if art.is_cachedir_tag {
                        let Some((sb, fc)) = measure_dir_if_safe_for_clean_with_progress(
                            &art.artifact_path,
                            &protected_ctx,
                            &cancel_bg,
                            |df, db| {
                                if df == 0 && db == 0 {
                                    return;
                                }
                                let total_files = scanned_files_counter
                                    .fetch_add(df, Ordering::Relaxed)
                                    .saturating_add(df);
                                let total_bytes = found_bytes_counter
                                    .fetch_add(db, Ordering::Relaxed)
                                    .saturating_add(db);
                                if let Some(tx) = &progress_tx {
                                    match tx.try_send(CleanerProgress {
                                        module_id: "dev.projects".to_string(),
                                        scanned_files: total_files,
                                        found_bytes: total_bytes,
                                    }) {
                                        Ok(()) => {}
                                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                            tracing::trace!(
                                                "dropped dev.projects progress: queue full"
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
                            return Ok(Vec::new());
                        };
                        (sb, fc, Vec::new())
                    } else {
                        let (sb, fc) =
                            measure_path_with_progress(&art.artifact_path, &cancel_bg, |df, db| {
                                if df == 0 && db == 0 {
                                    return;
                                }
                                let total_files = scanned_files_counter
                                    .fetch_add(df, Ordering::Relaxed)
                                    .saturating_add(df);
                                let total_bytes = found_bytes_counter
                                    .fetch_add(db, Ordering::Relaxed)
                                    .saturating_add(db);
                                if let Some(tx) = &progress_tx {
                                    match tx.try_send(CleanerProgress {
                                        module_id: "dev.projects".to_string(),
                                        scanned_files: total_files,
                                        found_bytes: total_bytes,
                                    }) {
                                        Ok(()) => {}
                                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                            tracing::trace!(
                                                "dropped dev.projects progress: queue full"
                                            );
                                        }
                                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                            tracing::trace!("progress receiver dropped");
                                        }
                                    }
                                }
                            })?;
                        (sb, fc, Vec::new())
                    };
                    if size_bytes == 0 && file_count == 0 {
                        return Ok(Vec::new());
                    }

                    let project_name = art
                        .project_dir
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "project".to_string());
                    let artifact_name = art
                        .artifact_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "artifact".to_string());

                    let guard_label = format!("Build process in {project_name}");
                    let mut emitted = vec![CleanItem {
                        id: make_item_id("dev.projects", &art.artifact_path.to_string_lossy()),
                        cleaner_id: "dev.projects".to_string(),
                        label: format!("{project_name}/{artifact_name} ({})", art.label),
                        path: art.artifact_path,
                        allowed_root: Some(art.project_dir.clone()),
                        size_bytes,
                        file_count,
                        category: CleanerCategory::DevProject,
                        risk: art.risk,
                        method: CleanMethod::FileDelete,
                        selected_by_default,
                        requires_elevation: None,
                        active_pids: active_pids.clone(),
                        activity: Some(activity),
                        guard_process_names: Vec::new(),
                        guard_app_label: Some(guard_label.clone()),
                        notes,
                    }];

                    if art.is_rust_target && collect_sweep {
                        for mut sweep_item in sweep_items {
                            if is_excluded(&sweep_item.path, &excludes)
                                || is_protected_cleaner_target(&sweep_item.path)
                                || is_container_or_vm_storage_path(
                                    &sweep_item.path,
                                    Some(&home_dir),
                                )
                                || is_read_only_filesystem(&sweep_item.path)
                            {
                                continue;
                            }
                            sweep_item.guard_app_label = Some(guard_label.clone());
                            if !active_pids.is_empty() {
                                sweep_item.active_pids = active_pids.clone();
                                sweep_item.selected_by_default = false;
                                sweep_item.activity = Some(ProjectActivityStatus::Active {
                                    pids: active_pids.clone(),
                                });
                                let guard = format!(
                                    "Active build process detected (PIDs: {:?})",
                                    active_pids
                                );
                                sweep_item.notes = Some(match sweep_item.notes {
                                    Some(existing) => format!("{existing}; {guard}"),
                                    None => guard,
                                });
                            }
                            if let Some(badge) = &git_dirty_note {
                                sweep_item.selected_by_default = false;
                                sweep_item.notes = Some(match sweep_item.notes {
                                    Some(existing) => format!("{existing}; {badge}"),
                                    None => badge.clone(),
                                });
                            }
                            if let Some(guard_note) = &mole_guard_note {
                                sweep_item.selected_by_default = false;
                                sweep_item.notes = Some(match sweep_item.notes {
                                    Some(existing) => format!("{existing}; {guard_note}"),
                                    None => guard_note.clone(),
                                });
                            }
                            emitted.push(sweep_item);
                        }
                    }

                    Ok(emitted)
                })
                .collect();

            let mut items = Vec::new();
            for res in results {
                items.extend(res?);
            }

            items.sort_by(|a, b| a.path.cmp(&b.path));
            Ok((items, git_repos))
        })
        .await?;
        crate::registry::record_discovered_git_repos(&scan_root_for_cache, discovered_git_repos);
        Ok(items)
    }
}

fn collect_project_artifacts(
    root: &Path,
    home: Option<&Path>,
    excludes: &[String],
    cancel: &CancellationToken,
) -> Result<Vec<DetectedArtifact>, CleanerError> {
    collect_project_artifacts_and_git_repos(root, home, excludes, cancel).map(|(a, _)| a)
}

fn collect_project_artifacts_and_git_repos(
    root: &Path,
    home: Option<&Path>,
    excludes: &[String],
    cancel: &CancellationToken,
) -> Result<(Vec<DetectedArtifact>, Vec<PathBuf>), CleanerError> {
    if crate::fs_util::in_jwalk_pool() {
        return collect_project_artifacts_with_parallelism(
            root,
            home,
            excludes,
            cancel,
            jwalk::Parallelism::Serial,
        );
    }

    let parallelism = match crate::fs_util::shared_jwalk_pool() {
        Some(pool) => jwalk::Parallelism::RayonExistingPool {
            pool: Arc::clone(pool),
            busy_timeout: None,
        },
        None => jwalk::Parallelism::Serial,
    };

    match collect_project_artifacts_with_parallelism(root, home, excludes, cancel, parallelism) {
        Ok(items) => Ok(items),
        Err(CleanerError::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut => {
            tracing::debug!(
                path = %root.display(),
                error = %err,
                "dedicated jwalk pool reported busy timeout; retrying serially"
            );
            collect_project_artifacts_with_parallelism(
                root,
                home,
                excludes,
                cancel,
                jwalk::Parallelism::Serial,
            )
        }
        Err(err) => Err(err),
    }
}

fn collect_project_artifacts_with_parallelism(
    root: &Path,
    home: Option<&Path>,
    excludes: &[String],
    cancel: &CancellationToken,
    parallelism: jwalk::Parallelism,
) -> Result<(Vec<DetectedArtifact>, Vec<PathBuf>), CleanerError> {
    if !is_real_dir(root)
        || is_read_only_filesystem(root)
        || is_container_or_vm_storage_path(root, home)
    {
        return Ok((Vec::new(), Vec::new()));
    }

    let root_dev = path_device_id(root);
    let child_mounts = Arc::new(collect_mount_points_under(root));
    let child_mounts_outer = Arc::clone(&child_mounts);
    let collected: Arc<Mutex<Vec<DetectedArtifact>>> = Arc::new(Mutex::new(Vec::new()));
    let collected_cb = Arc::clone(&collected);
    let discovered_git: Arc<Mutex<Vec<(PathBuf, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let discovered_git_cb = Arc::clone(&discovered_git);
    let excludes_owned: Vec<String> = excludes.to_vec();
    let root_owned = root.to_path_buf();
    let home_owned = home.map(Path::to_path_buf);

    let walker = WalkDirGeneric::<(Option<PathBuf>, ())>::new(root)
        .parallelism(parallelism)
        .follow_links(false)
        .skip_hidden(false)
        .process_read_dir(move |depth, dir_path, python_root_state, children| {
            // `depth == None` is the synthetic parent callback for `root` itself; never prune `root`.
            if depth.is_none() {
                return;
            }
            if dir_path != root_owned
                && (is_excluded(dir_path, &excludes_owned)
                    || is_protected_cleaner_target(dir_path)
                    || is_container_or_vm_storage_path(dir_path, home_owned.as_deref()))
            {
                for child in children.iter_mut().flatten() {
                    child.read_children = None;
                }
                return;
            }

            let mut has_cargo = false;
            let mut has_node = false;
            let mut has_nx = false;
            let mut has_turbo = false;
            let mut has_python = false;
            let mut has_jvm = false;
            let mut has_composer = false;
            let mut has_csproj = false;
            let mut has_zig = false;
            let mut has_dart = false;
            let mut has_angular = false;
            let mut has_terraform = false;
            let mut has_unity = false;
            let mut has_unreal = false;
            let mut has_godot = false;
            let mut has_elixir = false;
            let mut has_haskell = false;
            let mut has_swift = false;
            let mut has_cmake = false;
            let mut has_cachedir_tag = false;
            let mut manifests = Vec::new();

            for child in children.iter().flatten() {
                if child.file_type().is_file() {
                    let fname = child.file_name().to_string_lossy();
                    match fname.as_ref() {
                        "Cargo.toml" => {
                            has_cargo = true;
                            manifests.push(child.path());
                        }
                        "package.json" => {
                            has_node = true;
                            manifests.push(child.path());
                        }
                        "nx.json" => {
                            has_nx = true;
                            manifests.push(child.path());
                        }
                        "turbo.json" | "turbo.jsonc" => {
                            has_turbo = true;
                            manifests.push(child.path());
                        }
                        "moon.yml" => {
                            manifests.push(child.path());
                        }
                        "pyproject.toml" | "requirements.txt" => {
                            has_python = true;
                            manifests.push(child.path());
                        }
                        "pom.xml" | "build.gradle" | "build.gradle.kts" => {
                            has_jvm = true;
                            manifests.push(child.path());
                        }
                        "composer.json" => {
                            has_composer = true;
                            manifests.push(child.path());
                        }
                        "build.zig" | "build.zig.zon" => {
                            has_zig = true;
                            manifests.push(child.path());
                        }
                        "pubspec.yaml" => {
                            has_dart = true;
                            manifests.push(child.path());
                        }
                        "terragrunt.hcl" => {
                            manifests.push(child.path());
                        }
                        "angular.json" => {
                            has_angular = true;
                            manifests.push(child.path());
                        }
                        ".terraform.lock.hcl" => {
                            has_terraform = true;
                            manifests.push(child.path());
                        }
                        "project.godot" => {
                            has_godot = true;
                            manifests.push(child.path());
                        }
                        "mix.exs" => {
                            has_elixir = true;
                            manifests.push(child.path());
                        }
                        "stack.yaml" => {
                            has_haskell = true;
                            manifests.push(child.path());
                        }
                        "Package.swift" => {
                            has_swift = true;
                            manifests.push(child.path());
                        }
                        "CMakeLists.txt" => {
                            has_cmake = true;
                            manifests.push(child.path());
                        }
                        "CACHEDIR.TAG" => {
                            has_cachedir_tag = true;
                        }
                        other if other.ends_with(".csproj") => {
                            has_csproj = true;
                            manifests.push(child.path());
                        }
                        other if other.ends_with(".tf") => {
                            has_terraform = true;
                            manifests.push(child.path());
                        }
                        other if other.ends_with(".uproject") => {
                            has_unreal = true;
                            manifests.push(child.path());
                        }
                        other if other.ends_with(".cabal") => {
                            has_haskell = true;
                            manifests.push(child.path());
                        }
                        _ => {}
                    }
                } else if child.file_type().is_dir() && child.file_name() == "ProjectSettings" {
                    let version_file = child.path().join("ProjectVersion.txt");
                    if is_real_file(&version_file) {
                        has_unity = true;
                        manifests.push(version_file);
                    }
                }
            }

            if dir_path != root_owned
                && has_cachedir_tag
                && !is_protected_cleaner_target(dir_path)
                && !is_container_or_vm_storage_path(dir_path, home_owned.as_deref())
                && !is_read_only_filesystem(dir_path)
                && is_valid_cachedir_tag(&dir_path.join("CACHEDIR.TAG"))
            {
                if let Ok(mut guard) = collected_cb.lock() {
                    guard.push(DetectedArtifact {
                        project_dir: dir_path.parent().unwrap_or(&root_owned).to_path_buf(),
                        artifact_path: dir_path.to_path_buf(),
                        label: "Standard Cache Directory (CACHEDIR.TAG)".to_string(),
                        risk: RiskLevel::Safe,
                        manifest_paths: manifests,
                        is_rust_target: false,
                        is_cachedir_tag: true,
                    });
                }
                for child in children.iter_mut().flatten() {
                    child.read_children = None;
                }
                return;
            }

            if has_python && python_root_state.is_none() {
                *python_root_state = Some(dir_path.to_path_buf());
            }

            let mut local_detected = Vec::new();
            let mut local_git_entries = Vec::new();

            for child in children.iter_mut().flatten() {
                let ft = child.file_type();
                if ft.is_symlink() {
                    continue;
                }
                if child.file_name() == ".git" {
                    let child_path = child.path();
                    if !is_excluded(&child_path, &excludes_owned) {
                        local_git_entries.push((child_path, ft.is_dir()));
                    }
                    child.read_children = None;
                    continue;
                }
                if !ft.is_dir() {
                    continue;
                }
                let child_path = child.path();
                if is_excluded(&child_path, &excludes_owned)
                    || is_protected_cleaner_target(&child_path)
                    || is_container_or_vm_storage_path(&child_path, home_owned.as_deref())
                    || child_mounts.contains(&child_path)
                    || !is_same_device_dir(child.metadata(), root_dev)
                {
                    child.read_children = None;
                    continue;
                }

                let name = child.file_name().to_string_lossy().into_owned();
                let mut artifact_label: Option<&'static str> = None;
                let mut artifact_risk = RiskLevel::Moderate;
                let mut artifact_path_override: Option<PathBuf> = None;
                let mut artifact_project_dir = dir_path.to_path_buf();
                let mut is_rust_target = false;

                if has_cargo && name == "target" {
                    artifact_label = Some("Rust target");
                    is_rust_target = true;
                } else if has_node
                    && matches!(
                        name.as_str(),
                        "node_modules" | ".next" | ".vite" | ".svelte-kit" | ".astro"
                    )
                {
                    artifact_label = Some(match name.as_str() {
                        "node_modules" => "Node dependencies",
                        ".next" => "Next.js build cache",
                        ".svelte-kit" => "SvelteKit build cache",
                        ".astro" => "Astro build cache",
                        _ => "Vite cache",
                    });
                } else if name == ".turbo"
                    && (has_node || has_turbo || is_real_dir(&child_path.join("cache")))
                {
                    let cache_path = child_path.join("cache");
                    if is_safe_subartifact_dir(
                        &cache_path,
                        root_dev,
                        &child_mounts,
                        &excludes_owned,
                        home_owned.as_deref(),
                    ) {
                        artifact_label = Some("Turborepo cache");
                        artifact_risk = RiskLevel::Safe;
                        artifact_path_override = Some(cache_path);
                    }
                } else if (has_node || has_angular)
                    && name == ".angular"
                    && is_real_dir(&child_path.join("cache"))
                {
                    let cache_path = child_path.join("cache");
                    if is_safe_subartifact_dir(
                        &cache_path,
                        root_dev,
                        &child_mounts,
                        &excludes_owned,
                        home_owned.as_deref(),
                    ) {
                        artifact_label = Some("Angular CLI cache");
                        artifact_path_override = Some(cache_path);
                    }
                } else if name == ".moon" && is_real_dir(&child_path.join("cache")) {
                    let cache_path = child_path.join("cache");
                    if is_safe_subartifact_dir(
                        &cache_path,
                        root_dev,
                        &child_mounts,
                        &excludes_owned,
                        home_owned.as_deref(),
                    ) {
                        artifact_label = Some("Moonrepo build cache");
                        artifact_risk = RiskLevel::Safe;
                        artifact_path_override = Some(cache_path);
                    }
                } else if name == ".nx" {
                    let _ = has_nx;
                    for (sub_name, sub_label) in [
                        ("cache", "Nx build cache"),
                        ("workspace-data", "Nx workspace data cache"),
                    ] {
                        let sub_path = child_path.join(sub_name);
                        if is_safe_subartifact_dir(
                            &sub_path,
                            root_dev,
                            &child_mounts,
                            &excludes_owned,
                            home_owned.as_deref(),
                        ) {
                            local_detected.push(DetectedArtifact {
                                project_dir: artifact_project_dir.clone(),
                                artifact_path: sub_path,
                                label: sub_label.to_string(),
                                risk: RiskLevel::Safe,
                                manifest_paths: manifests.clone(),
                                is_rust_target: false,
                                is_cachedir_tag: false,
                            });
                        }
                    }
                    child.read_children = None;
                    continue;
                } else if (has_zig && matches!(name.as_str(), ".zig-cache" | "zig-out"))
                    || (name == ".zig-cache" && has_zig_cache_signature(&child_path))
                {
                    if name == ".zig-cache" {
                        artifact_label = Some("Zig build cache");
                        artifact_risk = RiskLevel::Safe;
                    } else {
                        artifact_label = Some("Zig build output");
                    }
                } else if has_dart && name == ".dart_tool" {
                    artifact_label = Some("Dart/Flutter tool cache");
                } else if name == ".terragrunt-cache" {
                    artifact_label = Some("Terragrunt cache");
                } else if has_terraform && name == ".terraform" {
                    artifact_label = Some("Terraform providers & modules");
                    artifact_risk = RiskLevel::Moderate;
                } else if has_unity && matches!(name.as_str(), "Library" | "Temp" | "Obj") {
                    artifact_label = Some("Unity build cache");
                    artifact_risk = RiskLevel::Moderate;
                } else if has_unreal && matches!(name.as_str(), "Intermediate" | "DerivedDataCache")
                {
                    artifact_label = Some("Unreal Engine build cache");
                    artifact_risk = RiskLevel::Moderate;
                } else if has_godot && name == ".godot" {
                    artifact_label = Some("Godot editor cache");
                    artifact_risk = RiskLevel::Safe;
                } else if has_elixir && name == "_build" {
                    artifact_label = Some("Elixir build output");
                    artifact_risk = RiskLevel::Safe;
                } else if has_elixir && name == "deps" {
                    artifact_label = Some("Elixir dependencies");
                    artifact_risk = RiskLevel::Moderate;
                } else if has_haskell && matches!(name.as_str(), ".stack-work" | "dist-newstyle") {
                    artifact_label = Some("Haskell build cache");
                    artifact_risk = RiskLevel::Safe;
                } else if has_swift && name == ".build" {
                    artifact_label = Some("SwiftPM build cache");
                    artifact_risk = RiskLevel::Safe;
                } else if has_cmake && name == "CMakeFiles" {
                    artifact_label = Some("CMake build cache");
                    artifact_risk = RiskLevel::Safe;
                } else if std::fs::symlink_metadata(child_path.join("CMakeLists.txt")).is_err()
                    && is_real_file(&child_path.join("CMakeCache.txt"))
                    && is_real_dir(&child_path.join("CMakeFiles"))
                {
                    artifact_label = Some("CMake build output");
                    artifact_risk = RiskLevel::Moderate;
                } else if (name == ".gocache" || name == "gocache")
                    && has_go_cache_readme_signature(&child_path)
                {
                    artifact_label = Some("Go build cache");
                } else if has_python && matches!(name.as_str(), ".venv" | "venv") {
                    artifact_label = Some("Python virtualenv");
                    artifact_risk = RiskLevel::Caution;
                } else if has_python
                    && matches!(
                        name.as_str(),
                        "__pycache__" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache"
                    )
                {
                    artifact_label = Some("Python artifact");
                    artifact_risk = RiskLevel::Safe;
                } else if name == "__pycache__"
                    && let Some(py_root) = python_root_state.as_ref()
                {
                    artifact_label = Some("Python bytecode cache");
                    artifact_risk = RiskLevel::Safe;
                    artifact_project_dir = py_root.clone();
                } else if has_jvm && matches!(name.as_str(), "build" | "target") {
                    artifact_label = Some("JVM build output");
                } else if has_composer && name == "vendor" {
                    artifact_label = Some("Composer vendor");
                } else if has_csproj && matches!(name.as_str(), "bin" | "obj") {
                    artifact_label = Some(".NET build output");
                } else if name.starts_with('.')
                    && !PRUNED_DIRS.contains(&name.as_str())
                    && !matches!(
                        name.as_str(),
                        ".claude" | ".codex" | ".gemini" | ".vscode" | ".idea" | ".cursor"
                    )
                    && is_real_file(&child_path.join("CACHEDIR.TAG"))
                    && is_valid_cachedir_tag(&child_path.join("CACHEDIR.TAG"))
                {
                    artifact_label = Some("Standard Cache Directory (CACHEDIR.TAG)");
                    artifact_risk = RiskLevel::Safe;
                }

                if let Some(label) = artifact_label {
                    let has_override = artifact_path_override.is_some();
                    let target_path = artifact_path_override.unwrap_or(child_path);
                    if has_override || !is_read_only_filesystem(&target_path) {
                        local_detected.push(DetectedArtifact {
                            project_dir: artifact_project_dir,
                            artifact_path: target_path,
                            label: label.to_string(),
                            risk: artifact_risk,
                            manifest_paths: manifests.clone(),
                            is_rust_target,
                            is_cachedir_tag: label == "Standard Cache Directory (CACHEDIR.TAG)",
                        });
                    }
                    // Skip recursion inside matched artifact directories.
                    child.read_children = None;
                    continue;
                }

                if should_prune_dir(&child_path, &name, home_owned.as_deref(), &root_owned) {
                    child.read_children = None;
                }
            }

            if !local_git_entries.is_empty()
                && let Ok(mut guard) = discovered_git_cb.lock()
            {
                guard.extend(local_git_entries);
            }
            if !local_detected.is_empty()
                && let Ok(mut guard) = collected_cb.lock()
            {
                guard.extend(local_detected);
            }
        });

    for entry in walker {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if let Err(err) = entry {
            if err.is_busy() {
                tracing::debug!(
                    path = %root.display(),
                    error = %err,
                    "jwalk busy timeout during project artifact scan; retrying serially"
                );
                return Err(CleanerError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    err.to_string(),
                )));
            }
            tracing::debug!(error = %err, "skipping unreadable project entry");
        }
    }

    let mut out = collected
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default();
    let mut seen = HashSet::new();
    out.retain(|a| seen.insert(a.artifact_path.clone()));

    let raw_git = discovered_git
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default();
    let mut git_repos = Vec::with_capacity(raw_git.len());
    for (dot_git_path, is_dir) in raw_git {
        if let Some(repo_root) = crate::dev::git_hygiene::validate_and_resolve_git_entry(
            &dot_git_path,
            is_dir,
            &child_mounts_outer,
            home,
            root_dev,
        ) {
            git_repos.push(repo_root);
        }
    }
    Ok((out, git_repos))
}

fn is_real_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
}

fn has_zig_cache_signature(dir: &Path) -> bool {
    is_real_dir(&dir.join("o"))
        || is_real_dir(&dir.join("h"))
        || is_real_dir(&dir.join("z"))
        || is_real_dir(&dir.join("tmp"))
        || is_valid_cachedir_tag(&dir.join("CACHEDIR.TAG"))
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn is_same_device_dir(
    meta_res: std::result::Result<std::fs::Metadata, jwalk::Error>,
    root_dev: Option<u64>,
) -> bool {
    #[cfg(unix)]
    if let Some(expected_dev) = root_dev {
        use std::os::unix::fs::MetadataExt;
        return meta_res
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.dev() == expected_dev);
    }
    true
}

fn is_safe_subartifact_dir(
    path: &Path,
    root_dev: Option<u64>,
    child_mounts: &HashSet<PathBuf>,
    excludes: &[String],
    home: Option<&Path>,
) -> bool {
    if !is_real_dir(path)
        || is_excluded(path, excludes)
        || is_protected_cleaner_target(path)
        || is_container_or_vm_storage_path(path, home)
        || child_mounts.contains(path)
    {
        return false;
    }
    #[cfg(unix)]
    if let Some(expected_dev) = root_dev
        && path_device_id(path) != Some(expected_dev)
    {
        return false;
    }
    #[cfg(not(unix))]
    let _ = root_dev;
    !is_read_only_filesystem(path)
}

fn should_prune_dir(path: &Path, name: &str, home: Option<&Path>, scan_root: &Path) -> bool {
    let mnt_root = Path::new("/mnt");
    if !broomie_platform::path_starts_with(scan_root, mnt_root)
        && broomie_platform::path_starts_with(path, mnt_root)
    {
        return true;
    }
    if name.starts_with('.') {
        return true;
    }
    if is_container_or_vm_storage_path(path, home) {
        return true;
    }
    PRUNED_DIRS.contains(&name)
}

/// Validates the standard `CACHEDIR.TAG` signature (`Signature: 8a477f597d28d172789f06886806bc55`).
pub fn is_valid_cachedir_tag(tag_path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(tag_path) else {
        return false;
    };
    let mut buf = [0u8; 64];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    buf[..n].starts_with(CACHEDIR_TAG_PREFIX)
}

fn is_workspace_root_dir(dir: &Path) -> bool {
    const WORKSPACE_MANIFESTS: &[&str] = &[
        "Cargo.toml",
        "package.json",
        "pnpm-workspace.yaml",
        "turbo.json",
        "turbo.jsonc",
        "nx.json",
        "moon.yml",
        "go.work",
        "pyproject.toml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "build.zig",
        "build.zig.zon",
        "pubspec.yaml",
        "terragrunt.hcl",
        "angular.json",
        "project.godot",
        "mix.exs",
        "stack.yaml",
        "Package.swift",
        "CMakeLists.txt",
    ];
    WORKSPACE_MANIFESTS
        .iter()
        .any(|m| is_real_file(&dir.join(m)))
        || is_real_file(&dir.join(".moon").join("workspace.yml"))
}

fn find_active_build_pids(
    processes: &[ProcessInfo],
    project_dir: &Path,
    scan_root: &Path,
) -> Vec<u32> {
    let mut pids = Vec::new();
    for proc_info in processes {
        if !is_build_process(proc_info) {
            continue;
        }
        let cwd_match = proc_info.cwd.as_deref().is_some_and(|cwd| {
            cwd == project_dir
                || broomie_platform::path_starts_with(cwd, project_dir)
                || (broomie_platform::path_starts_with(project_dir, cwd)
                    && cwd != scan_root
                    && cwd.parent().is_some()
                    && is_workspace_root_dir(cwd))
        });
        let exe_match = proc_info
            .exe
            .as_deref()
            .is_some_and(|exe| broomie_platform::path_starts_with(exe, project_dir));
        let cmd_match = proc_info.cmd.iter().any(|arg| {
            let p = Path::new(arg);
            p.is_absolute() && broomie_platform::path_starts_with(p, project_dir)
        });
        if cwd_match || exe_match || cmd_match {
            pids.push(proc_info.pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn is_build_process(proc_info: &ProcessInfo) -> bool {
    let name_norm = normalize_proc_token(&proc_info.name);
    if BUILD_PROCESS_NAMES.contains(&name_norm.as_str()) {
        return true;
    }
    if let Some(exe_name) = proc_info
        .exe
        .as_deref()
        .and_then(|p| p.file_name())
        .map(|n| normalize_proc_token(&n.to_string_lossy()))
        && BUILD_PROCESS_NAMES.contains(&exe_name.as_str())
    {
        return true;
    }
    if let Some(cmd0) = proc_info.cmd.first() {
        let base = Path::new(cmd0)
            .file_name()
            .map(|n| normalize_proc_token(&n.to_string_lossy()))
            .unwrap_or_else(|| normalize_proc_token(cmd0));
        if BUILD_PROCESS_NAMES.contains(&base.as_str()) {
            return true;
        }
    }
    false
}

fn update_latest(latest: &mut Option<SystemTime>, candidate: SystemTime) {
    *latest = Some(match *latest {
        Some(prev) => prev.max(candidate),
        None => candidate,
    });
}

fn scan_recent_mtime_bounded(
    root: &Path,
    skip_path: &Path,
    max_depth: usize,
    max_entries: usize,
    latest: &mut Option<SystemTime>,
) -> bool {
    let root_dev = path_device_id(root);
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return true;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > max_entries {
                return true;
            }
            let path = entry.path();
            if path == skip_path {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_symlink()
                && meta.is_file()
                && let Ok(mtime) = meta.modified()
            {
                update_latest(latest, mtime);
            }
            if !meta.file_type().is_symlink()
                && meta.is_dir()
                && !name_str.starts_with('.')
                && !PRUNED_DIRS.contains(&name_str.as_ref())
                && !is_container_or_vm_storage_path(&path, None)
            {
                #[cfg(unix)]
                if let Some(expected_dev) = root_dev {
                    use std::os::unix::fs::MetadataExt;
                    if meta.dev() != expected_dev {
                        continue;
                    }
                }
                #[cfg(not(unix))]
                let _ = root_dev;
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
            }
        }
    }
    false
}

fn compute_idle_days(
    now: DateTime<Utc>,
    project_dir: &Path,
    artifact_path: &Path,
    manifest_paths: &[PathBuf],
) -> Option<u64> {
    let mut latest: Option<SystemTime> = std::fs::symlink_metadata(artifact_path)
        .and_then(|m| m.modified())
        .ok();

    if let Ok(proj_meta) = std::fs::symlink_metadata(project_dir)
        && let Ok(mtime) = proj_meta.modified()
    {
        update_latest(&mut latest, mtime);
    }

    for manifest in manifest_paths {
        if let Ok(meta) = std::fs::symlink_metadata(manifest)
            && let Ok(mtime) = meta.modified()
        {
            update_latest(&mut latest, mtime);
        }
    }

    // Check immediate files of the artifact dir and bounded shallow source files in project_dir
    // so active coding in `src/` isn't misclassified as Stale when manifests are older.
    if let Ok(entries) = std::fs::read_dir(artifact_path) {
        for entry in entries.flatten().take(64) {
            if let Ok(meta) = std::fs::symlink_metadata(entry.path())
                && !meta.file_type().is_symlink()
                && meta.is_file()
                && let Ok(mtime) = meta.modified()
            {
                update_latest(&mut latest, mtime);
            }
        }
    }
    if scan_recent_mtime_bounded(project_dir, artifact_path, 3, 256, &mut latest) {
        // Fail closed when traversal hits entry/permission limits so large active repos are
        // never misclassified as stale/idle or conflated with 0 days old.
        return None;
    }

    let latest_mtime = latest?;
    let latest_dt: DateTime<Utc> = latest_mtime.into();
    Some(now.signed_duration_since(latest_dt).num_days().max(0) as u64)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn should_prune_dir_respects_scan_root_under_mnt() {
        let mnt_proj = Path::new("/mnt/data/projects");
        assert!(should_prune_dir(
            mnt_proj,
            "projects",
            None,
            Path::new("/home/user")
        ));
        assert!(!should_prune_dir(
            mnt_proj,
            "projects",
            None,
            Path::new("/mnt/data")
        ));
    }

    #[tokio::test]
    async fn cachedir_tag_with_secret_or_env_is_not_emitted() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = tmp.path();
        let bad_cache = root.join("code/bad-cache");
        let good_cache = root.join("code/good-cache");
        std::fs::create_dir_all(&bad_cache).expect("mkdir bad");
        std::fs::create_dir_all(&good_cache).expect("mkdir good");

        std::fs::write(
            bad_cache.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .expect("write bad tag");
        std::fs::write(bad_cache.join(".env"), b"SECRET=1\n").expect("write .env");
        std::fs::write(bad_cache.join("blob.bin"), vec![1u8; 4096]).expect("write bad blob");

        std::fs::write(
            good_cache.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .expect("write good tag");
        std::fs::write(good_cache.join("blob.bin"), vec![2u8; 4096]).expect("write good blob");

        let paths = broomie_platform::StandardPaths::for_home(root.to_path_buf());
        let inspector = broomie_platform::MockProcessBackend::default();
        let ctx = ScanContext {
            paths: &paths,
            profile: &broomie_platform::PlatformProfile::detect(),
            inspector: &inspector,
            idle_days_threshold: 0,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: true,
            include_recent_projects: true,
            progress_tx: None,
        };
        let items = HomeProjectScanner::new()
            .scan(&ctx, &CancellationToken::new())
            .await
            .expect("scan");

        assert!(
            !items.iter().any(|i| i.path == bad_cache),
            "CACHEDIR.TAG dir containing .env must fail closed and not be emitted"
        );
        assert!(items.iter().any(|i| i.path == good_cache));
    }
}
