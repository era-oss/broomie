use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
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

        let mut items = scan_dev_targets(
            "dev.nodejs",
            CleanerCategory::DevGlobal,
            &[
                "npm", "pnpm", "yarn", "bun", "corepack", "nx", "turbo", "deno",
            ],
            &node_specs,
            ctx,
            cancel,
        )
        .await?;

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

        items.extend(
            scan_dev_targets(
                "dev.nodejs",
                CleanerCategory::DevGlobal,
                &[
                    "playwright",
                    "puppeteer",
                    "chrome-headless",
                    "headless_shell",
                    "cypress",
                ],
                &browser_specs,
                ctx,
                cancel,
            )
            .await?,
        );

        Ok(items)
    }
}
