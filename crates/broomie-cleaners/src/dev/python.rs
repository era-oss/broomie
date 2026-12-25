use std::path::Path;

use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::fs_util::{
    is_symlink_or_reparse_point, make_item_id, measure_path_dedup_inodes, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global Python ecosystem cache cleaner (pip, uv, poetry, conda/micromamba).
pub struct PythonDevCleaner;

#[async_trait]
impl CleanerModule for PythonDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.python".to_string(),
            name: "Python Package & Tooling Caches".to_string(),
            description:
                "pip, uv, poetry, ruff, mypy, pre-commit, prek, conda, and micromamba caches"
                    .to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, _profile: &PlatformProfile) -> SupportStatus {
        // Always supported (matching GoDevCleaner) so orphaned ~/.cache/pip, ~/.cache/uv,
        // and ~/.conda/pkgs caches remain discoverable even when no Python binary is in PATH.
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        let pip_specs = [DevTargetSpec {
            label: "pip Wheel & HTTP Cache",
            env_overrides: &[("PIP_CACHE_DIR", "")],
            templates: &[
                "$XDG_CACHE_HOME/pip",
                "~/.cache/pip",
                "~/Library/Caches/pip",
                "%LOCALAPPDATA%/pip/Cache",
            ],
            risk: RiskLevel::Safe,
            notes: None,
        }];
        let mut items = scan_dev_targets(
            "dev.python",
            CleanerCategory::DevGlobal,
            &["pip", "pip3"],
            &pip_specs,
            ctx,
            cancel,
        )
        .await?;

        let uv_specs = [DevTargetSpec {
            label: "uv Package Cache",
            env_overrides: &[("UV_CACHE_DIR", "")],
            templates: &[
                "$XDG_CACHE_HOME/uv",
                "~/.cache/uv",
                "~/Library/Caches/uv",
                "%LOCALAPPDATA%/uv/cache",
            ],
            risk: RiskLevel::Safe,
            notes: None,
        }];
        let mut uv_items = scan_dev_targets(
            "dev.python",
            CleanerCategory::DevGlobal,
            &["uv"],
            &uv_specs,
            ctx,
            cancel,
        )
        .await?;
        if ctx.profile.has_toolchain(DevToolchain::Uv) {
            let mut prune_items = Vec::new();
            for item in &mut uv_items {
                let cache_dir = item.path.clone();
                let cancel_bg = cancel.clone();
                let (est_bytes, est_files) = run_blocking_scan(move || {
                    estimate_uv_unreferenced_bytes(&cache_dir, &cancel_bg)
                })
                .await?;
                let cache_dir_arg = item.path.to_string_lossy().into_owned();
                let safe_selected = item.selected_by_default;
                item.risk = RiskLevel::Moderate;
                item.selected_by_default = false;
                item.method = CleanMethod::CliCommand {
                    program: "uv".to_string(),
                    args: vec![
                        "cache".to_string(),
                        "clean".to_string(),
                        "--cache-dir".to_string(),
                        cache_dir_arg.clone(),
                    ],
                };
                item.allowed_root = None;
                let base_note = "Uses `uv cache clean` (removes full cache; active uv environments remain intact)";
                item.notes = Some(match item.notes.take() {
                    Some(existing) => format!("{base_note}; {existing}"),
                    None => base_note.to_string(),
                });

                let mut prune_item = item.clone();
                prune_item.id = make_item_id(
                    "dev.python",
                    &format!("{}:uv_cache_prune", item.path.to_string_lossy()),
                );
                prune_item.label = "uv Cache Prune (Unreferenced Only)".to_string();
                prune_item.size_bytes = est_bytes.min(item.size_bytes);
                prune_item.file_count = if prune_item.size_bytes > 0 {
                    est_files.max(1)
                } else {
                    0
                };
                prune_item.risk = RiskLevel::Safe;
                prune_item.selected_by_default = safe_selected;
                prune_item.method = CleanMethod::CliCommand {
                    program: "uv".to_string(),
                    args: vec![
                        "cache".to_string(),
                        "prune".to_string(),
                        "--cache-dir".to_string(),
                        cache_dir_arg,
                    ],
                };
                prune_item.notes = Some(match item.notes.as_deref() {
                    Some(n) if n.contains("Active service") || n.contains("cloud") => {
                        format!(
                            "Non-destructive: runs `uv cache prune --cache-dir` to remove unreferenced entries; {n}"
                        )
                    }
                    _ => "Non-destructive: runs `uv cache prune --cache-dir` to remove unreferenced archive and build cache entries"
                        .to_string(),
                });
                prune_items.push(prune_item);
            }
            uv_items.extend(prune_items);
        }
        items.extend(uv_items);

        let poetry_specs = [DevTargetSpec {
            label: "Poetry Cache",
            env_overrides: &[
                ("POETRY_CACHE_DIR", "cache"),
                ("POETRY_CACHE_DIR", "artifacts"),
            ],
            templates: &[
                "$XDG_CACHE_HOME/pypoetry/cache",
                "$XDG_CACHE_HOME/pypoetry/artifacts",
                "~/.cache/pypoetry/cache",
                "~/.cache/pypoetry/artifacts",
                "~/Library/Caches/pypoetry/cache",
                "~/Library/Caches/pypoetry/artifacts",
                "%LOCALAPPDATA%/pypoetry/Cache/cache",
                "%LOCALAPPDATA%/pypoetry/Cache/artifacts",
            ],
            risk: RiskLevel::Safe,
            notes: Some("Poetry HTTP/wheel artifacts only; virtualenvs/ is preserved"),
        }];
        items.extend(
            scan_dev_targets(
                "dev.python",
                CleanerCategory::DevGlobal,
                &["poetry"],
                &poetry_specs,
                ctx,
                cancel,
            )
            .await?,
        );

        let ruff_specs = [DevTargetSpec {
            label: "Ruff Linter Cache",
            env_overrides: &[("RUFF_CACHE_DIR", "")],
            templates: &[
                "$XDG_CACHE_HOME/ruff",
                "~/.cache/ruff",
                "~/Library/Caches/ruff",
                "%LOCALAPPDATA%/ruff",
            ],
            risk: RiskLevel::Safe,
            notes: None,
        }];
        items.extend(
            scan_dev_targets(
                "dev.python",
                CleanerCategory::DevGlobal,
                &["ruff"],
                &ruff_specs,
                ctx,
                cancel,
            )
            .await?,
        );

        let mypy_specs = [DevTargetSpec {
            label: "mypy Type Cache",
            env_overrides: &[("MYPY_CACHE_DIR", "")],
            templates: &[
                "$XDG_CACHE_HOME/mypy",
                "~/.cache/mypy",
                "~/.mypy_cache",
                "~/Library/Caches/mypy",
            ],
            risk: RiskLevel::Safe,
            notes: None,
        }];
        items.extend(
            scan_dev_targets(
                "dev.python",
                CleanerCategory::DevGlobal,
                &["mypy"],
                &mypy_specs,
                ctx,
                cancel,
            )
            .await?,
        );

        let pre_commit_specs = [DevTargetSpec {
            label: "pre-commit Hook Cache",
            env_overrides: &[("PRE_COMMIT_HOME", "")],
            templates: &[
                "$XDG_CACHE_HOME/pre-commit",
                "~/.cache/pre-commit",
                "~/Library/Caches/pre-commit",
                "%LOCALAPPDATA%/pre-commit",
            ],
            risk: RiskLevel::Safe,
            notes: Some("Cached pre-commit hook virtual environments (recreated automatically)"),
        }];
        items.extend(
            scan_dev_targets(
                "dev.python",
                CleanerCategory::DevGlobal,
                &["pre-commit"],
                &pre_commit_specs,
                ctx,
                cancel,
            )
            .await?,
        );

        let prek_specs = [DevTargetSpec {
            label: "prek Hook Cache",
            env_overrides: &[("PREK_HOME", "")],
            templates: &[
                "$XDG_CACHE_HOME/prek",
                "~/.cache/prek",
                "~/Library/Caches/prek",
                "%LOCALAPPDATA%/prek",
            ],
            risk: RiskLevel::Safe,
            notes: Some("Cached prek hook repositories and toolchains (recreated automatically)"),
        }];
        items.extend(
            scan_dev_targets(
                "dev.python",
                CleanerCategory::DevGlobal,
                &["prek"],
                &prek_specs,
                ctx,
                cancel,
            )
            .await?,
        );

        let conda_specs = [DevTargetSpec {
            label: "Conda / Micromamba Package Cache",
            env_overrides: &[("CONDA_PKGS_DIRS", ""), ("MAMBA_ROOT_PREFIX", "pkgs")],
            templates: &[
                "~/.conda/pkgs",
                "~/miniconda3/pkgs",
                "~/anaconda3/pkgs",
                "~/miniforge3/pkgs",
                "~/mambaforge/pkgs",
                "~/micromamba/pkgs",
                "$XDG_DATA_HOME/mamba/pkgs",
                "~/.local/share/mamba/pkgs",
                "$XDG_CACHE_HOME/mamba",
                "~/Library/Caches/mamba",
                "$XDG_CACHE_HOME/micromamba",
                "~/Library/Caches/micromamba",
                "%LOCALAPPDATA%/miniconda3/pkgs",
                "%LOCALAPPDATA%/anaconda3/pkgs",
            ],
            risk: RiskLevel::Moderate,
            notes: Some("Conda and micromamba package tarballs and extracted cache"),
        }];
        items.extend(
            scan_dev_targets(
                "dev.python",
                CleanerCategory::DevGlobal,
                &["conda", "micromamba", "mamba"],
                &conda_specs,
                ctx,
                cancel,
            )
            .await?,
        );

        Ok(items)
    }
}

fn dir_has_external_hardlinks(
    dir: &Path,
    cancel: &CancellationToken,
) -> Result<bool, CleanerError> {
    #[cfg(not(unix))]
    {
        let _ = (dir, cancel);
        Ok(false)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        use crate::fs_util::run_walk_with_serial_fallback;
        run_walk_with_serial_fallback(dir, |walker| {
            for entry_res in walker {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let Ok(entry) = entry_res else {
                    continue;
                };
                let ft = entry.file_type();
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                if let Ok(m) = entry.metadata()
                    && m.nlink() > 1
                {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }
}

/// Estimates reclaimable `(bytes, file_count)` for `uv cache prune` without mutating the cache.
///
/// Counts `builds*` / `environments*` directories plus `archive*` entries that do not have
/// active external hardlinks (`nlink > 1`), while excluding preserved wheel/sdist/index buckets.
pub fn estimate_uv_unreferenced_bytes(
    cache_dir: &Path,
    cancel: &CancellationToken,
) -> Result<(u64, u64), CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let Ok(root_meta) = std::fs::symlink_metadata(cache_dir) else {
        return Ok((0, 0));
    };
    if is_symlink_or_reparse_point(&root_meta) || !root_meta.is_dir() {
        return Ok((0, 0));
    }

    let Ok(entries) = std::fs::read_dir(cache_dir) else {
        return Ok((0, 0));
    };

    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut saw_known_bucket = false;

    for entry in entries.flatten() {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name == ".lock" || name == ".gitignore" || name == "cachedir.tag" {
            continue;
        }

        if name == "builds" || name.starts_with("builds-v") || name.starts_with("environments-v") {
            saw_known_bucket = true;
            let (bytes, files) = measure_path_dedup_inodes(&path, cancel)?;
            total_bytes = total_bytes.saturating_add(bytes);
            total_files = total_files.saturating_add(files);
        } else if name == "archive" || name.starts_with("archive-v") {
            saw_known_bucket = true;
            if meta.is_dir()
                && let Ok(sub_entries) = std::fs::read_dir(&path)
            {
                for sub in sub_entries.flatten() {
                    if cancel.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }
                    let sub_path = sub.path();
                    let Ok(sub_meta) = std::fs::symlink_metadata(&sub_path) else {
                        continue;
                    };
                    if is_symlink_or_reparse_point(&sub_meta) {
                        continue;
                    }
                    if sub_meta.is_dir() {
                        if dir_has_external_hardlinks(&sub_path, cancel)? {
                            continue;
                        }
                        let (bytes, files) = measure_path_dedup_inodes(&sub_path, cancel)?;
                        total_bytes = total_bytes.saturating_add(bytes);
                        total_files = total_files.saturating_add(files);
                    } else if sub_meta.is_file() {
                        #[cfg(unix)]
                        let referenced = {
                            use std::os::unix::fs::MetadataExt;
                            sub_meta.nlink() > 1
                        };
                        #[cfg(not(unix))]
                        let referenced = false;
                        if !referenced {
                            let (bytes, files) = measure_path_dedup_inodes(&sub_path, cancel)?;
                            total_bytes = total_bytes.saturating_add(bytes);
                            total_files = total_files.saturating_add(files);
                        }
                    }
                }
            }
        } else if name.starts_with("wheels-v")
            || name.starts_with("sdists-v")
            || name.starts_with("simple-v")
            || name.starts_with("interpreter-v")
        {
            saw_known_bucket = true;
        }
    }

    if !saw_known_bucket {
        return measure_path_dedup_inodes(cache_dir, cancel);
    }

    Ok((total_bytes, total_files))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn uv_unreferenced_estimate_counts_unlinked_archives_and_builds_only() {
        let tmp = TempDir::new().expect("tempdir");
        let uv_dir = tmp.path().join(".cache/uv");
        let unlinked = uv_dir.join("archive-v0/unlinked_pkg/mod.py");
        let linked = uv_dir.join("archive-v0/linked_pkg/mod.py");
        let build = uv_dir.join("builds-v0/b1/out.whl");
        let wheel = uv_dir.join("wheels-v8/pkg/kept.whl");
        for p in [&unlinked, &linked, &build, &wheel] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, vec![b'x'; 4096]).unwrap();
        }
        #[cfg(unix)]
        {
            let venv_file = tmp.path().join("venv/mod.py");
            std::fs::create_dir_all(venv_file.parent().unwrap()).unwrap();
            std::fs::hard_link(&linked, &venv_file).unwrap();
        }

        let (bytes, files) =
            estimate_uv_unreferenced_bytes(&uv_dir, &CancellationToken::new()).unwrap();
        assert!(bytes > 0, "expected non-zero uv prune estimate");
        // The hardlink fixture is POSIX-only, so `files` is only meaningful there.
        #[cfg(not(unix))]
        let _ = files;
        #[cfg(unix)]
        {
            assert_eq!(files, 2, "only unlinked archive + build file should count");
            let total = measure_path_dedup_inodes(&uv_dir, &CancellationToken::new())
                .unwrap()
                .0;
            assert!(
                bytes < total,
                "kept wheel + linked archive must be excluded"
            );
        }
    }

    #[test]
    fn support_status_is_always_supported_for_orphaned_caches() {
        let profile = PlatformProfile {
            os: broomie_platform::OsKind::Linux(broomie_platform::LinuxDistro::Ubuntu),
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        assert!(matches!(
            PythonDevCleaner.support_status(&profile),
            SupportStatus::Supported
        ));
    }
}
