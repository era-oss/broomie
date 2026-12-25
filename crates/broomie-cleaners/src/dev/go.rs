use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, resolve_env_override_paths, scan_dev_targets};
use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_program_in_path, is_protected_cleaner_target,
    list_processes_blocking_safe, make_item_id, matching_process_pids, measure_path,
    run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const GO_CACHE_README_SIGNATURE: &str =
    "This directory holds cached build artifacts from the Go build system";

/// Global Go toolchain cache cleaner (`go-build`, scattered `gocache-*`/`go-build-*`, `GOMODCACHE`, `golangci-lint`).
pub struct GoDevCleaner;

/// Returns `true` if `dir/README` contains the official Go build cache signature.
pub fn has_go_cache_readme_signature(dir: &Path) -> bool {
    let readme = dir.join("README");
    let Ok(mut file) = std::fs::File::open(readme) else {
        return false;
    };
    let mut buf = [0u8; 1024];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    let text = String::from_utf8_lossy(&buf[..n]);
    text.contains(GO_CACHE_README_SIGNATURE)
}

/// Returns `true` if `dir` is a verified non-symlink Go build cache directory containing both
/// the official non-symlink `README` signature and at least one 2-character hex bucket subdir.
pub fn is_verified_go_build_cache(dir: &Path) -> bool {
    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if crate::fs_util::is_symlink_or_reparse_point(&dir_meta) || !dir_meta.is_dir() {
        return false;
    }
    let readme = dir.join("README");
    let Ok(readme_meta) = std::fs::symlink_metadata(&readme) else {
        return false;
    };
    if crate::fs_util::is_symlink_or_reparse_point(&readme_meta)
        || !readme_meta.is_file()
        || !has_go_cache_readme_signature(dir)
    {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        name_str.len() == 2
            && name_str.bytes().all(|b| b.is_ascii_hexdigit())
            && crate::fs_util::is_real_dir(&entry.path())
    })
}

fn collect_scattered_go_caches(paths: &broomie_platform::StandardPaths) -> Vec<PathBuf> {
    let mut cache_parents = Vec::new();
    for tmpl in [
        "$XDG_CACHE_HOME",
        "~/.cache",
        "~/Library/Caches",
        "%LOCALAPPDATA%",
    ] {
        if let Some(p) = paths.expand_template(tmpl)
            && crate::fs_util::is_real_dir(&p)
            && !cache_parents.contains(&p)
        {
            cache_parents.push(p);
        }
    }

    let mut found = Vec::new();
    for parent in cache_parents {
        let Ok(entries) = std::fs::read_dir(&parent) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("gocache-") || name.starts_with("go-build-")) {
                continue;
            }
            let candidate = entry.path();
            if is_verified_go_build_cache(&candidate) {
                found.push(candidate);
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

#[async_trait]
impl CleanerModule for GoDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.go".to_string(),
            name: "Go Build & Module Caches".to_string(),
            description: "Go build cache, module download cache, and golangci-lint cache"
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
        let go_specs = [DevTargetSpec {
            label: "Go Build Cache (GOCACHE)",
            env_overrides: &[("GOCACHE", "")],
            templates: &[
                "$XDG_CACHE_HOME/go-build",
                "~/.cache/go-build",
                "~/Library/Caches/go-build",
                "%LOCALAPPDATA%/go-build",
            ],
            risk: RiskLevel::Safe,
            notes: None,
        }];

        let mut items = scan_dev_targets(
            "dev.go",
            CleanerCategory::DevGlobal,
            &["go", "gopls"],
            &go_specs,
            ctx,
            cancel,
        )
        .await?;

        let lint_specs = [DevTargetSpec {
            label: "golangci-lint Cache",
            env_overrides: &[("GOLANGCI_LINT_CACHE", "")],
            templates: &[
                "$XDG_CACHE_HOME/golangci-lint",
                "~/.cache/golangci-lint",
                "~/Library/Caches/golangci-lint",
                "%LOCALAPPDATA%/golangci-lint",
            ],
            risk: RiskLevel::Safe,
            notes: None,
        }];

        items.extend(
            scan_dev_targets(
                "dev.go",
                CleanerCategory::DevGlobal,
                &["golangci-lint", "go"],
                &lint_specs,
                ctx,
                cancel,
            )
            .await?,
        );

        let go_proc_names = vec![
            "go".to_string(),
            "gopls".to_string(),
            "golangci-lint".to_string(),
        ];
        let procs = list_processes_blocking_safe(ctx.inspector)?;
        let active_pids = matching_process_pids(&procs, &go_proc_names);

        let has_go = ctx.profile.has_toolchain(DevToolchain::Go) || is_program_in_path("go");
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();
        let mut seen: HashSet<PathBuf> = items.iter().map(|i| i.path.clone()).collect();

        let (extra_items, extra_files, extra_bytes) = run_blocking_scan(move || {
            let mut extra = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            // 1. Scattered custom Go build caches (`gocache-*`, `go-build-*`) verified via README + hex buckets.
            for cache_dir in collect_scattered_go_caches(&paths) {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !seen.insert(cache_dir.clone())
                    || is_excluded(&cache_dir, &excludes)
                    || is_protected_cleaner_target(&cache_dir)
                {
                    continue;
                }
                let (size_bytes, file_count) = measure_path(&cache_dir, &cancel_bg)?;
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }
                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);

                let selected_by_default = active_pids.is_empty();
                let mut notes = Some("Verified scattered Go build cache (README + hex buckets)".to_string());
                if !active_pids.is_empty() {
                    notes = Some(format!(
                        "Verified scattered Go build cache; Active process guard: {} running process(es) detected",
                        active_pids.len()
                    ));
                }

                extra.push(CleanItem {
                    id: make_item_id("dev.go", &cache_dir.to_string_lossy()),
                    cleaner_id: "dev.go".to_string(),
                    label: "Go Scattered Build Cache".to_string(),
                    allowed_root: cache_dir.parent().map(Path::to_path_buf),
                    path: cache_dir,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::DevGlobal,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    selected_by_default,
                    requires_elevation: None,
                    active_pids: active_pids.clone(),
                    activity: None,
                    guard_process_names: go_proc_names.clone(),
                    guard_app_label: Some("Go".to_string()),
                    notes,
                });
            }

            // 2. Active GOMODCACHE only (precedence: GOMODCACHE > GOPATH/pkg/mod > ~/go/pkg/mod)
            // because `go clean -modcache` operates only on the single active Go module cache.
            let mut mod_candidates = Vec::new();
            mod_candidates.extend(resolve_env_override_paths("GOMODCACHE", "", &paths.home));
            if mod_candidates.is_empty() {
                mod_candidates.extend(resolve_env_override_paths(
                    "GOPATH",
                    "pkg/mod",
                    &paths.home,
                ));
            }
            if let Some(default_mod) = paths.expand_template("~/go/pkg/mod")
                && crate::fs_util::is_real_dir(&default_mod)
            {
                mod_candidates.push(default_mod);
            }

            for mod_dir in mod_candidates
                .into_iter()
                .filter(|d| crate::fs_util::is_real_dir(d))
                .take(1)
            {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !seen.insert(mod_dir.clone())
                    || is_excluded(&mod_dir, &excludes)
                    || is_protected_cleaner_target(&mod_dir)
                {
                    continue;
                }
                let (size_bytes, file_count) = measure_path(&mod_dir, &cancel_bg)?;
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }
                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);

                let (method, mut notes) = if has_go {
                    (
                        CleanMethod::CliCommand {
                            program: "go".to_string(),
                            args: vec!["clean".to_string(), "-modcache".to_string()],
                        },
                        "Runs `go clean -modcache` (or SafetyGuard direct removal if `go` shim/binary is unavailable) to remove read-only module cache; requires re-downloading modules on next build".to_string(),
                    )
                } else {
                    (
                        CleanMethod::FileDelete,
                        "Orphaned Go module cache (read-only files cleaned safely via SafetyGuard); requires re-downloading modules if Go is reinstalled".to_string(),
                    )
                };
                if !active_pids.is_empty() {
                    notes.push_str(&format!(
                        "; Active process guard: {} running process(es) detected",
                        active_pids.len()
                    ));
                }

                extra.push(CleanItem {
                    id: make_item_id("dev.go", &mod_dir.to_string_lossy()),
                    cleaner_id: "dev.go".to_string(),
                    label: "Go Module Cache (GOMODCACHE)".to_string(),
                    allowed_root: mod_dir.parent().map(Path::to_path_buf),
                    path: mod_dir,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::DevGlobal,
                    risk: RiskLevel::Moderate,
                    method,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: active_pids.clone(),
                    activity: None,
                    guard_process_names: go_proc_names.clone(),
                    guard_app_label: Some("Go".to_string()),
                    notes: Some(notes),
                });
            }

            Ok((extra, total_files, total_bytes))
        })
        .await?;

        if extra_files > 0 || extra_bytes > 0 {
            emit_progress(ctx, "dev.go", extra_files, extra_bytes);
        }
        items.extend(extra_items);
        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn collect_scattered_go_caches_includes_localappdata() {
        let tmp = TempDir::new().expect("tempdir");
        let scattered = tmp.path().join("AppData/Local/gocache-custom");
        std::fs::create_dir_all(scattered.join("0a")).expect("mkdir bucket");
        std::fs::write(
            scattered.join("README"),
            format!("{GO_CACHE_README_SIGNATURE}\n"),
        )
        .expect("write README");
        let paths = broomie_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        let found = collect_scattered_go_caches(&paths);
        assert!(
            found.contains(&scattered),
            "expected %LOCALAPPDATA%/gocache-custom in {found:?}"
        );
    }
}
