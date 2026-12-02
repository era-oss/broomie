use async_trait::async_trait;
use broomie_platform::{DevToolchain, OsKind, PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global JVM and mobile development cache cleaner (Gradle, Maven, Xcode, CocoaPods, Android).
pub struct JvmMobileDevCleaner;

#[async_trait]
impl CleanerModule for JvmMobileDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.jvm_mobile".to_string(),
            name: "JVM & Mobile Build Caches".to_string(),
            description: "Gradle, Maven, Xcode DerivedData/Archives/Simulators, CocoaPods, and Android caches".to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Moderate,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        let has_toolchain = profile.has_toolchain(DevToolchain::Gradle)
            || profile.has_toolchain(DevToolchain::Maven)
            || profile.has_toolchain(DevToolchain::XcodeBuild)
            || matches!(profile.os, OsKind::MacOs { .. });
        if has_toolchain {
            SupportStatus::Supported
        } else {
            // Still scan ~/.gradle, ~/.m2, ~/.android if user has them even without PATH entry.
            SupportStatus::Supported
        }
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        let specs = [
            DevTargetSpec {
                label: "Gradle Global Caches",
                env_overrides: &[
                    ("GRADLE_USER_HOME", "caches"),
                    ("GRADLE_USER_HOME", "wrapper/dists"),
                ],
                templates: &["~/.gradle/caches", "~/.gradle/wrapper/dists"],
                risk: RiskLevel::Moderate,
                notes: None,
            },
            DevTargetSpec {
                label: "Maven Local Repository Cache",
                env_overrides: &[],
                templates: &["~/.m2/repository"],
                risk: RiskLevel::Moderate,
                notes: Some("Clearing ~/.m2/repository requires re-downloading dependencies"),
            },
            DevTargetSpec {
                label: "Xcode DerivedData",
                env_overrides: &[],
                templates: &["~/Library/Developer/Xcode/DerivedData"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Xcode Archives",
                env_overrides: &[],
                templates: &["~/Library/Developer/Xcode/Archives"],
                risk: RiskLevel::Caution,
                notes: Some("Contains archived release builds & dSYMs"),
            },
            DevTargetSpec {
                label: "Xcode CoreSimulator Caches",
                env_overrides: &[],
                templates: &["~/Library/Developer/CoreSimulator/Caches"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Xcode iOS DeviceSupport",
                env_overrides: &[],
                templates: &["~/Library/Developer/Xcode/iOS DeviceSupport"],
                risk: RiskLevel::Moderate,
                notes: Some(
                    "iOS device debug symbol caches; re-extracted automatically when connecting a device",
                ),
            },
            DevTargetSpec {
                label: "CocoaPods Cache",
                env_overrides: &[],
                templates: &["~/Library/Caches/CocoaPods"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Android SDK / Studio Caches",
                env_overrides: &[
                    ("ANDROID_USER_HOME", "build-cache"),
                    ("ANDROID_USER_HOME", "cache"),
                ],
                templates: &[
                    "~/.android/build-cache",
                    "~/.android/cache",
                    "~/Library/Caches/Google/AndroidStudio*",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
        ];

        scan_dev_targets(
            "dev.jvm_mobile",
            CleanerCategory::DevGlobal,
            &["gradle", "java", "xcodebuild", "adb"],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
