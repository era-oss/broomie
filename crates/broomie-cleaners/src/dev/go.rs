use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global Go toolchain cache cleaner (`go-build`, `GOMODCACHE`, `golangci-lint`).
pub struct GoDevCleaner;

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

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        if profile.has_toolchain(DevToolchain::Go) {
            SupportStatus::Supported
        } else {
            SupportStatus::Unavailable {
                reason: "Go toolchain not detected in PATH".to_string(),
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
                label: "Go Build Cache (GOCACHE)",
                env_overrides: &[("GOCACHE", "")],
                templates: &[
                    "$XDG_CACHE_HOME/go-build",
                    "~/Library/Caches/go-build",
                    "%LOCALAPPDATA%/go-build",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Go Module Cache (GOMODCACHE)",
                env_overrides: &[("GOMODCACHE", ""), ("GOPATH", "pkg/mod")],
                templates: &["~/go/pkg/mod"],
                risk: RiskLevel::Moderate,
                notes: Some("Requires re-downloading Go modules on next build"),
            },
            DevTargetSpec {
                label: "golangci-lint Cache",
                env_overrides: &[("GOLANGCI_LINT_CACHE", "")],
                templates: &[
                    "$XDG_CACHE_HOME/golangci-lint",
                    "~/Library/Caches/golangci-lint",
                    "%LOCALAPPDATA%/golangci-lint",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
        ];

        scan_dev_targets(
            "dev.go",
            CleanerCategory::DevGlobal,
            &["go", "gopls", "golangci-lint"],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
