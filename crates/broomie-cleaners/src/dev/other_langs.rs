use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global caches for .NET NuGet, PHP Composer, Ruby Bundler, C/C++ ccache, and Bazel.
pub struct OtherLangsDevCleaner;

#[async_trait]
impl CleanerModule for OtherLangsDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.other_langs".to_string(),
            name: ".NET, PHP, Ruby, C/C++ & Bazel Caches".to_string(),
            description: "NuGet, Composer, Bundler, ccache, and Bazel global caches".to_string(),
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
        let specs = [
            DevTargetSpec {
                label: ".NET NuGet Package Cache",
                env_overrides: &[("NUGET_PACKAGES", "")],
                templates: &[
                    "~/.nuget/packages",
                    "$XDG_DATA_HOME/NuGet/v3-cache",
                    "%LOCALAPPDATA%/NuGet/v3-cache",
                ],
                risk: RiskLevel::Moderate,
                notes: None,
            },
            DevTargetSpec {
                label: "PHP Composer Cache",
                env_overrides: &[("COMPOSER_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/composer",
                    "~/.composer/cache",
                    "~/Library/Caches/composer",
                    "%LOCALAPPDATA%/Composer",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Ruby Bundler Cache",
                env_overrides: &[],
                templates: &["~/.bundle/cache"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "C/C++ ccache",
                env_overrides: &[("CCACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/ccache",
                    "~/.ccache",
                    "~/Library/Caches/ccache",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Bazel Output Cache",
                env_overrides: &[],
                templates: &[
                    "$XDG_CACHE_HOME/bazel",
                    "~/.cache/bazel",
                    "~/Library/Caches/bazel",
                ],
                risk: RiskLevel::Moderate,
                notes: None,
            },
            DevTargetSpec {
                label: "GitHub CLI Cache",
                env_overrides: &[],
                templates: &[
                    "$XDG_CACHE_HOME/gh",
                    "~/.cache/gh",
                    "~/Library/Caches/gh",
                    "%LOCALAPPDATA%/gh",
                ],
                risk: RiskLevel::Safe,
                notes: Some("GitHub CLI HTTP response cache only; auth config is preserved"),
            },
            DevTargetSpec {
                label: "Nix Evaluation & Tarball Cache",
                env_overrides: &[],
                templates: &[
                    "$XDG_CACHE_HOME/nix",
                    "~/.cache/nix",
                    "~/Library/Caches/nix",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Nix tarball and evaluation cache only; /nix/store is untouched"),
            },
        ];

        scan_dev_targets(
            "dev.other_langs",
            CleanerCategory::DevGlobal,
            &[
                "dotnet",
                "composer",
                "bundle",
                "ccache",
                "bazel",
                "gh",
                "nix",
                "nix-daemon",
            ],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
