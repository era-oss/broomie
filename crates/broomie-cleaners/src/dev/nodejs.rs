use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global Node.js ecosystem cache cleaner (npm, pnpm, yarn, bun, playwright, cypress).
pub struct NodeDevCleaner;

#[async_trait]
impl CleanerModule for NodeDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.nodejs".to_string(),
            name: "Node.js Package & Browser Caches".to_string(),
            description: "npm, pnpm, yarn, bun, Playwright, and Cypress global caches".to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        let has_any = [
            DevToolchain::Node,
            DevToolchain::Npm,
            DevToolchain::Pnpm,
            DevToolchain::Yarn,
            DevToolchain::Bun,
        ]
        .into_iter()
        .any(|tc| profile.has_toolchain(tc));

        if has_any {
            SupportStatus::Supported
        } else {
            SupportStatus::Unavailable {
                reason: "No Node.js/npm/pnpm/yarn/bun toolchain detected in PATH".to_string(),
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
                templates: &["~/.bun/install/cache"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Playwright Browser Binaries",
                env_overrides: &[("PLAYWRIGHT_BROWSERS_PATH", "")],
                templates: &[
                    "$XDG_CACHE_HOME/ms-playwright",
                    "~/Library/Caches/ms-playwright",
                    "%LOCALAPPDATA%/ms-playwright",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("Large browser binaries; re-download via npx playwright install"),
            },
            DevTargetSpec {
                label: "Cypress Binary Cache",
                env_overrides: &[("CYPRESS_CACHE_FOLDER", "")],
                templates: &[
                    "$XDG_CACHE_HOME/Cypress",
                    "~/Library/Caches/Cypress",
                    "%LOCALAPPDATA%/Cypress/Cache",
                ],
                risk: RiskLevel::Moderate,
                notes: None,
            },
        ];

        scan_dev_targets(
            "dev.nodejs",
            CleanerCategory::DevGlobal,
            &["npm", "pnpm", "yarn", "bun", "corepack", "nx"],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
