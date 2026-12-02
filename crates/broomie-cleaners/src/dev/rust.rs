use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global Rust toolchain cache cleaner (`~/.cargo/registry/cache`, `git/db`, `sccache`).
pub struct RustDevCleaner;

#[async_trait]
impl CleanerModule for RustDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.rust".to_string(),
            name: "Rust & Cargo Caches".to_string(),
            description: "Cargo registry crate cache, git db checkouts, and sccache".to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        if profile.has_toolchain(DevToolchain::Rust) || profile.has_toolchain(DevToolchain::Ccache)
        {
            SupportStatus::Supported
        } else {
            SupportStatus::Unavailable {
                reason: "Rust toolchain not detected in PATH".to_string(),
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
                label: "Cargo Registry Cache (.crate archives)",
                env_overrides: &[("CARGO_HOME", "registry/cache")],
                templates: &["~/.cargo/registry/cache"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Cargo Registry Unpacked Sources",
                env_overrides: &[("CARGO_HOME", "registry/src")],
                templates: &["~/.cargo/registry/src"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Cargo Git DB",
                env_overrides: &[("CARGO_HOME", "git/db")],
                templates: &["~/.cargo/git/db"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "sccache Compiler Cache",
                env_overrides: &[("SCCACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/sccache",
                    "~/Library/Caches/Mozilla.sccache",
                    "%LOCALAPPDATA%/Mozilla/sccache",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
        ];

        scan_dev_targets(
            "dev.rust",
            CleanerCategory::DevGlobal,
            &["cargo", "rustc", "rust-analyzer", "sccache"],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
