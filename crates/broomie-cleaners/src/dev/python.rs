use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::fs_util::{is_program_in_path, make_item_id};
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
            name: "Python Package Caches".to_string(),
            description: "pip, uv, poetry, conda, and micromamba package download caches"
                .to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        let has_any = [
            DevToolchain::Python,
            DevToolchain::Pip,
            DevToolchain::Uv,
            DevToolchain::Poetry,
            DevToolchain::Conda,
        ]
        .into_iter()
        .any(|tc| profile.has_toolchain(tc))
            || is_program_in_path("micromamba");

        if has_any {
            SupportStatus::Supported
        } else {
            SupportStatus::Unavailable {
                reason: "No Python/pip/uv/poetry/conda toolchain detected in PATH".to_string(),
            }
        }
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
                item.risk = RiskLevel::Moderate;
                item.selected_by_default = false;
                item.method = CleanMethod::CliCommand {
                    program: "uv".to_string(),
                    args: vec!["cache".to_string(), "clean".to_string()],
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
                prune_item.risk = RiskLevel::Safe;
                prune_item.selected_by_default = prune_item.active_pids.is_empty();
                prune_item.method = CleanMethod::CliCommand {
                    program: "uv".to_string(),
                    args: vec!["cache".to_string(), "prune".to_string()],
                };
                prune_item.notes = Some(
                    "Non-destructive: runs `uv cache prune` to remove only unreferenced entries"
                        .to_string(),
                );
                prune_items.push(prune_item);
            }
            uv_items.extend(prune_items);
        }
        items.extend(uv_items);

        let poetry_specs = [DevTargetSpec {
            label: "Poetry Cache",
            env_overrides: &[("POETRY_CACHE_DIR", "")],
            templates: &[
                "$XDG_CACHE_HOME/pypoetry",
                "~/Library/Caches/pypoetry",
                "%LOCALAPPDATA%/pypoetry/Cache",
            ],
            risk: RiskLevel::Safe,
            notes: None,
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
