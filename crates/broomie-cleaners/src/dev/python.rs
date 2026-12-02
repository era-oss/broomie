use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global Python ecosystem cache cleaner (pip, uv, poetry, conda).
pub struct PythonDevCleaner;

#[async_trait]
impl CleanerModule for PythonDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.python".to_string(),
            name: "Python Package Caches".to_string(),
            description: "pip, uv, poetry, and conda package download caches".to_string(),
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
        .any(|tc| profile.has_toolchain(tc));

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
        let specs = [
            DevTargetSpec {
                label: "pip Wheel & HTTP Cache",
                env_overrides: &[("PIP_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/pip",
                    "~/Library/Caches/pip",
                    "%LOCALAPPDATA%/pip/Cache",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "uv Package Cache",
                env_overrides: &[("UV_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/uv",
                    "~/Library/Caches/uv",
                    "%LOCALAPPDATA%/uv/cache",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Poetry Cache",
                env_overrides: &[("POETRY_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/pypoetry",
                    "~/Library/Caches/pypoetry",
                    "%LOCALAPPDATA%/pypoetry/Cache",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Conda Package Cache",
                env_overrides: &[("CONDA_PKGS_DIRS", "")],
                templates: &[
                    "~/.conda/pkgs",
                    "~/miniconda3/pkgs",
                    "~/anaconda3/pkgs",
                    "~/miniforge3/pkgs",
                    "~/mambaforge/pkgs",
                    "~/micromamba/pkgs",
                    "%LOCALAPPDATA%/miniconda3/pkgs",
                    "%LOCALAPPDATA%/anaconda3/pkgs",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("Conda package tarballs and extracted cache"),
            },
        ];

        scan_dev_targets(
            "dev.python",
            CleanerCategory::DevGlobal,
            &["pip", "pip3", "uv", "poetry", "conda"],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
