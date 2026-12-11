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
            name: "Ruby, Dart, Zig, .NET, PHP, C/C++, Terraform, Trivy & Bazel".to_string(),
            description:
                "RubyGems, Bundler, Pub, Zig, NuGet, Composer, ccache, Terraform, Trivy & Bazel caches"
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
                label: "RubyGems Cache",
                env_overrides: &[("GEM_HOME", "cache")],
                templates: &[
                    "~/.gem/cache",
                    "~/.local/share/gem/cache",
                    "$XDG_CACHE_HOME/gem",
                    "~/.cache/gem",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Downloaded .gem package archives (installed gems are untouched)"),
            },
            DevTargetSpec {
                label: "Dart / Flutter Pub Cache",
                env_overrides: &[("PUB_CACHE", "hosted"), ("PUB_CACHE", "git/cache")],
                templates: &[
                    "~/.pub-cache/hosted",
                    "~/.pub-cache/git/cache",
                    "$XDG_CACHE_HOME/dart",
                    "~/.cache/dart",
                    "%LOCALAPPDATA%/Pub/Cache/hosted",
                    "%LOCALAPPDATA%/Pub/Cache/git/cache",
                ],
                risk: RiskLevel::Caution,
                notes: Some(
                    "Dart/Flutter downloaded package archives only (preserves bin/, global_packages/, and credentials.json; next build re-fetches dependencies)",
                ),
            },
            DevTargetSpec {
                label: "Zig Global Cache",
                env_overrides: &[("ZIG_GLOBAL_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/zig",
                    "~/.cache/zig",
                    "~/Library/Caches/zig",
                    "%LOCALAPPDATA%/zig",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "C/C++ ccache",
                env_overrides: &[("CCACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/ccache",
                    "~/.cache/ccache",
                    "~/.ccache",
                    "~/Library/Caches/ccache",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Terraform Plugin Cache",
                env_overrides: &[("TF_PLUGIN_CACHE_DIR", "")],
                templates: &[
                    "~/.terraform.d/plugin-cache",
                    "$XDG_CACHE_HOME/terraform",
                    "~/.cache/terraform",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Cached Terraform provider binaries (re-downloaded by terraform init)"),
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
            DevTargetSpec {
                label: "Buck2 Build Cache",
                env_overrides: &[],
                templates: &[
                    "$XDG_CACHE_HOME/buck2",
                    "~/.cache/buck2",
                    "~/Library/Caches/buck2",
                    "%LOCALAPPDATA%/buck2",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("Buck2 global cache only; project sources are untouched"),
            },
            DevTargetSpec {
                label: "Dagger Engine & Cache",
                env_overrides: &[],
                templates: &[
                    "$XDG_CACHE_HOME/dagger",
                    "~/.cache/dagger",
                    "~/Library/Caches/dagger",
                    "%LOCALAPPDATA%/dagger",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Dagger CLI/SDK local cache"),
            },
            DevTargetSpec {
                label: "sccache Compiler Cache",
                env_overrides: &[("SCCACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/sccache",
                    "~/.cache/sccache",
                    "~/Library/Caches/Mozilla.sccache",
                    "%LOCALAPPDATA%/Mozilla/sccache",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Shared compilation cache for Rust/C/C++ (rebuilt automatically)"),
            },
            DevTargetSpec {
                label: "vcpkg Binary & Download Cache",
                env_overrides: &[("VCPKG_DEFAULT_BINARY_CACHE", ""), ("VCPKG_DOWNLOADS", "")],
                templates: &[
                    "$XDG_CACHE_HOME/vcpkg",
                    "~/.cache/vcpkg",
                    "~/.vcpkg/downloads",
                    "~/Library/Caches/vcpkg",
                    "%LOCALAPPDATA%/vcpkg/archives",
                ],
                risk: RiskLevel::Safe,
                notes: Some("vcpkg downloaded source archives and binary cache"),
            },
            DevTargetSpec {
                label: "Conan Download & Package Cache",
                env_overrides: &[("CONAN_HOME", "p"), ("CONAN_HOME", "d")],
                templates: &["~/.conan2/d", "~/.conan2/p", "~/.conan/data"],
                risk: RiskLevel::Moderate,
                notes: Some("Conan 1/2 downloaded sources and compiled package cache"),
            },
            DevTargetSpec {
                label: "Coursier & sbt Artifact Cache",
                env_overrides: &[("COURSIER_CACHE", "")],
                templates: &[
                    "$XDG_CACHE_HOME/coursier",
                    "~/.cache/coursier",
                    "~/Library/Caches/Coursier",
                    "%LOCALAPPDATA%/Coursier/Cache",
                    "~/.ivy2/cache",
                    "~/.sbt/boot",
                    "~/Library/Caches/sbt",
                    "%LOCALAPPDATA%/sbt",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("Scala/JVM Coursier, Ivy2, and sbt boot caches"),
            },
            DevTargetSpec {
                label: "Haskell Cabal & Stack Cache",
                env_overrides: &[],
                templates: &[
                    "$XDG_CACHE_HOME/cabal",
                    "~/.cache/cabal",
                    "~/.cabal/packages",
                    "~/.stack/pantry",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("Haskell Cabal package tarballs and Stack pantry cache"),
            },
            DevTargetSpec {
                label: "Elixir Hex & Mix Cache",
                env_overrides: &[("HEX_HOME", "packages")],
                templates: &[
                    "~/.hex/packages",
                    "$XDG_CACHE_HOME/mix",
                    "~/.cache/mix",
                    "~/Library/Caches/mix",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Elixir Hex package tarballs and Mix cache"),
            },
            DevTargetSpec {
                label: "Julia Compiled & Scratch Cache",
                env_overrides: &[],
                templates: &[
                    "~/.julia/compiled",
                    "~/.julia/scratchspaces",
                    "~/.julia/logs",
                ],
                risk: RiskLevel::Safe,
                notes: Some(
                    "Julia precompiled caches, scratchspaces, and logs (environments preserved)",
                ),
            },
            DevTargetSpec {
                label: "R renv Global Package Cache",
                env_overrides: &[("RENV_PATHS_CACHE", "")],
                templates: &[
                    "$XDG_CACHE_HOME/R/renv",
                    "~/.cache/R/renv",
                    "~/Library/Caches/org.R-project.R/R/renv",
                    "%LOCALAPPDATA%/R/cache/R/renv",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("R renv global package cache (re-populated on renv::restore())"),
            },
        ];

        let mut items = Vec::new();
        for spec in &specs {
            let procs: &[&str] = match spec.label {
                ".NET NuGet Package Cache" => &["dotnet", "msbuild"],
                "PHP Composer Cache" => &["composer", "php"],
                "Ruby Bundler Cache" => &["bundle", "bundler", "ruby"],
                "RubyGems Cache" => &["gem", "ruby"],
                "Dart / Flutter Pub Cache" => &["dart", "flutter"],
                "Zig Global Cache" => &["zig"],
                "C/C++ ccache" => &["ccache", "gcc", "g++", "clang", "clang++"],
                "Terraform Plugin Cache" => &["terraform", "tofu"],
                "Bazel Output Cache" => &["bazel", "bazelisk"],
                "GitHub CLI Cache" => &["gh"],
                "Nix Evaluation & Tarball Cache" => &["nix", "nix-daemon"],
                "Buck2 Build Cache" => &["buck2"],
                "Dagger Engine & Cache" => &["dagger"],
                "sccache Compiler Cache" => &["sccache", "cargo", "rustc"],
                "vcpkg Binary & Download Cache" => &["vcpkg"],
                "Conan Download & Package Cache" => &["conan"],
                "Coursier & sbt Artifact Cache" => &["sbt", "cs", "coursier", "java"],
                "Haskell Cabal & Stack Cache" => &["cabal", "stack", "ghc"],
                "Elixir Hex & Mix Cache" => &["mix", "beam.smp"],
                "Julia Compiled & Scratch Cache" => &["julia"],
                "R renv Global Package Cache" => &["R", "Rscript"],
                _ => &[],
            };
            items.extend(
                scan_dev_targets(
                    "dev.other_langs",
                    CleanerCategory::DevGlobal,
                    procs,
                    std::slice::from_ref(spec),
                    ctx,
                    cancel,
                )
                .await?,
            );
        }

        let trivy_specs = [DevTargetSpec {
            label: "Trivy Vulnerability DB & Cache",
            env_overrides: &[("TRIVY_CACHE_DIR", "")],
            templates: &[
                "$XDG_CACHE_HOME/trivy",
                "~/.cache/trivy",
                "~/Library/Caches/trivy",
                "%LOCALAPPDATA%/trivy",
                "%USERPROFILE%/.cache/trivy",
            ],
            risk: RiskLevel::Safe,
            notes: Some(
                "Trivy vulnerability DB, Java DB, and scan cache (re-downloaded automatically)",
            ),
        }];
        items.extend(
            scan_dev_targets(
                "dev.other_langs",
                CleanerCategory::DevGlobal,
                &["trivy"],
                &trivy_specs,
                ctx,
                cancel,
            )
            .await?,
        );

        Ok(items)
    }
}
