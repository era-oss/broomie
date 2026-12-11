//! Hardlink-Aware Toolchain & Content-Addressable Store (CAS) Summary (`F08`).
//!
//! Measures Cargo, Rustup, Nix, mise, pnpm, and uv stores using [`measure_path_dedup_inodes`]
//! so hardlinked CAS stores (`pnpm`, `uv`, Nix) report true deduplicated disk consumption
//! alongside apparent sizes and hardlink savings.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, StandardPaths, SupportStatus};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::resolve_env_override_paths;
use crate::dev::sdk_retention::{SdkFamily, SdkVersionedEntry, apply_keep_latest_n_retention};
use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_real_dir, list_processes_blocking_safe, make_item_id,
    matching_process_pids, measure_dir_if_safe_for_clean, measure_path_hardlink_stats,
    normalize_lexical_path, run_blocking_scan, shared_protected_scan_context,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Developer toolchain or content-addressable store family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ToolchainStoreKind {
    Cargo,
    Rustup,
    Nix,
    Mise,
    Pnpm,
    Uv,
    Other,
}

/// Storage breakdown for a single toolchain cache or store directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainStoreEntry {
    pub id: String,
    pub kind: ToolchainStoreKind,
    pub name: String,
    pub path: PathBuf,
    pub apparent_bytes: u64,
    pub dedup_bytes: u64,
    pub hardlink_saved_bytes: u64,
    pub file_count: u64,
    pub uses_hardlink_cas: bool,
    pub note: String,
}

/// Aggregated hardlink-aware toolchain storage inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainInventory {
    pub entries: Vec<ToolchainStoreEntry>,
    pub total_apparent_bytes: u64,
    pub total_dedup_bytes: u64,
    pub total_hardlink_saved_bytes: u64,
}

/// Scans Cargo, Rustup, Nix, mise, pnpm, and uv store directories under `paths` with
/// hardlink inode deduplication.
pub fn scan_toolchains_inventory(
    paths: &StandardPaths,
    cancel: &CancellationToken,
) -> ToolchainInventory {
    scan_toolchains_inventory_with_extra_nix(paths, None, cancel)
}

/// Variant of [`scan_toolchains_inventory`] allowing an explicit Nix store root (e.g. `/nix/store`
/// or a synthetic test root).
pub fn scan_toolchains_inventory_with_extra_nix(
    paths: &StandardPaths,
    nix_store_root: Option<&Path>,
    cancel: &CancellationToken,
) -> ToolchainInventory {
    if cancel.is_cancelled() {
        return ToolchainInventory::default();
    }

    struct StoreSpec<'a> {
        kind: ToolchainStoreKind,
        name: &'a str,
        env_overrides: &'a [(&'a str, &'a str)],
        templates: &'a [&'a str],
        uses_hardlink_cas: bool,
        note: &'a str,
    }

    const SPECS: &[StoreSpec<'_>] = &[
        StoreSpec {
            kind: ToolchainStoreKind::Cargo,
            name: "Cargo Registry & Git Cache",
            env_overrides: &[("CARGO_HOME", "registry"), ("CARGO_HOME", "git")],
            templates: &["~/.cargo/registry", "~/.cargo/git"],
            uses_hardlink_cas: false,
            note: "Cargo crate tarballs, unpacked sources, and git checkouts",
        },
        StoreSpec {
            kind: ToolchainStoreKind::Rustup,
            name: "Rustup Toolchains & Downloads",
            env_overrides: &[("RUSTUP_HOME", "toolchains"), ("RUSTUP_HOME", "downloads")],
            templates: &["~/.rustup/toolchains", "~/.rustup/downloads"],
            uses_hardlink_cas: false,
            note: "Installed Rust toolchains and downloaded installer archives",
        },
        StoreSpec {
            kind: ToolchainStoreKind::Nix,
            name: "Nix User Cache & Profiles",
            env_overrides: &[],
            templates: &["$XDG_CACHE_HOME/nix", "~/.cache/nix", "~/.local/state/nix"],
            uses_hardlink_cas: true,
            note: "Nix evaluation/tarball caches and user profile state (hardlink-deduplicated)",
        },
        StoreSpec {
            kind: ToolchainStoreKind::Mise,
            name: "mise Toolchains & Downloads",
            env_overrides: &[("MISE_DATA_DIR", ""), ("MISE_CACHE_DIR", "")],
            templates: &[
                "$XDG_DATA_HOME/mise",
                "~/.local/share/mise",
                "$XDG_CACHE_HOME/mise",
                "~/.cache/mise",
            ],
            uses_hardlink_cas: false,
            note: "mise-en-place managed toolchains and download archives",
        },
        StoreSpec {
            kind: ToolchainStoreKind::Pnpm,
            name: "pnpm Content-Addressable Store",
            env_overrides: &[("PNPM_HOME", "store")],
            templates: &[
                "$XDG_DATA_HOME/pnpm/store",
                "~/.local/share/pnpm/store",
                "$XDG_CACHE_HOME/pnpm",
                "~/Library/pnpm/store",
                "%LOCALAPPDATA%/pnpm/store",
            ],
            uses_hardlink_cas: true,
            note: "Hardlink-deduplicated pnpm CAS store (counts unique inodes once)",
        },
        StoreSpec {
            kind: ToolchainStoreKind::Uv,
            name: "uv Package Cache & CAS",
            env_overrides: &[("UV_CACHE_DIR", "")],
            templates: &[
                "$XDG_CACHE_HOME/uv",
                "~/.cache/uv",
                "~/Library/Caches/uv",
                "%LOCALAPPDATA%/uv/cache",
            ],
            uses_hardlink_cas: true,
            note: "Hardlink/reflink-deduplicated uv wheel and archive cache",
        },
    ];

    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    for spec in SPECS {
        if cancel.is_cancelled() {
            return ToolchainInventory::default();
        }
        let mut candidates = Vec::new();
        for (var, sub) in spec.env_overrides {
            candidates.extend(resolve_env_override_paths(var, sub, &paths.home));
        }
        for tmpl in spec.templates {
            if let Some(p) = paths.expand_template(tmpl) {
                candidates.push(p);
            }
        }

        for dir in candidates {
            if cancel.is_cancelled() {
                return ToolchainInventory::default();
            }
            if !is_real_dir(&dir) || !seen.insert(dir.clone()) {
                continue;
            }
            let Ok(stats) = measure_path_hardlink_stats(&dir, cancel) else {
                continue;
            };
            if stats.apparent_bytes == 0 && stats.file_count == 0 {
                continue;
            }
            entries.push(ToolchainStoreEntry {
                id: make_item_id("dev.toolchains", &dir.to_string_lossy()),
                kind: spec.kind,
                name: spec.name.to_string(),
                path: dir,
                apparent_bytes: stats.apparent_bytes,
                dedup_bytes: stats.dedup_bytes,
                hardlink_saved_bytes: stats.apparent_bytes.saturating_sub(stats.dedup_bytes),
                file_count: stats.file_count,
                uses_hardlink_cas: spec.uses_hardlink_cas,
                note: spec.note.to_string(),
            });
        }
    }

    if let Some(nix_dir) = nix_store_root
        && is_real_dir(nix_dir)
        && seen.insert(nix_dir.to_path_buf())
        && let Ok(stats) = measure_path_hardlink_stats(nix_dir, cancel)
        && (stats.apparent_bytes > 0 || stats.file_count > 0)
    {
        entries.push(ToolchainStoreEntry {
            id: make_item_id("dev.toolchains", &nix_dir.to_string_lossy()),
            kind: ToolchainStoreKind::Nix,
            name: "Nix Store".to_string(),
            path: nix_dir.to_path_buf(),
            apparent_bytes: stats.apparent_bytes,
            dedup_bytes: stats.dedup_bytes,
            hardlink_saved_bytes: stats.apparent_bytes.saturating_sub(stats.dedup_bytes),
            file_count: stats.file_count,
            uses_hardlink_cas: true,
            note: "Nix store paths (hardlink-deduplicated via st_dev/st_ino)".to_string(),
        });
    }

    entries.sort_by(|a, b| {
        b.dedup_bytes
            .cmp(&a.dedup_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_apparent_bytes = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.apparent_bytes));
    let total_dedup_bytes = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.dedup_bytes));
    let total_hardlink_saved_bytes = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.hardlink_saved_bytes));

    ToolchainInventory {
        entries,
        total_apparent_bytes,
        total_dedup_bytes,
        total_hardlink_saved_bytes,
    }
}

/// Configurable Nix profile roots and active system/user symlinks for `nh clean`-style
/// generation retention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NixProfileRoots {
    pub profile_dirs: Vec<PathBuf>,
    pub current_system_link: PathBuf,
    pub booted_system_link: PathBuf,
    pub user_profile_links: Vec<PathBuf>,
}

impl NixProfileRoots {
    /// Resolves standard Nix profile directories and `/run/{current,booted}-system` links for
    /// `paths`, staying isolated under `paths.home` for synthetic `StandardPaths::for_home(...)`.
    #[must_use]
    pub fn for_paths(paths: &StandardPaths) -> Self {
        let mut profile_dirs = Vec::new();
        let mut user_profile_links = Vec::new();

        for tmpl in [
            "$XDG_STATE_HOME/nix/profiles",
            "~/.local/state/nix/profiles",
            "~/.local/state/nix/profiles/per-user",
        ] {
            if let Some(p) = paths.expand_template(tmpl)
                && !profile_dirs.contains(&p)
            {
                profile_dirs.push(p);
            }
        }
        for tmpl in [
            "~/.nix-profile",
            "$XDG_STATE_HOME/nix/profiles/profile",
            "~/.local/state/nix/profiles/profile",
            "$XDG_STATE_HOME/nix/profiles/home-manager",
            "~/.local/state/nix/profiles/home-manager",
        ] {
            if let Some(p) = paths.expand_template(tmpl)
                && !user_profile_links.contains(&p)
            {
                user_profile_links.push(p);
            }
        }

        if paths.is_real_home() {
            let sys_profiles = PathBuf::from("/nix/var/nix/profiles");
            if !profile_dirs.contains(&sys_profiles) {
                profile_dirs.push(sys_profiles.clone());
            }
            if let Ok(user) = std::env::var("USER")
                && !user.trim().is_empty()
            {
                let per_user = sys_profiles.join("per-user").join(user.trim());
                if !profile_dirs.contains(&per_user) {
                    profile_dirs.push(per_user.clone());
                }
                for link_name in ["profile", "home-manager", "channels"] {
                    let link = per_user.join(link_name);
                    if !user_profile_links.contains(&link) {
                        user_profile_links.push(link);
                    }
                }
            }
            let sys_link = sys_profiles.join("system");
            if !user_profile_links.contains(&sys_link) {
                user_profile_links.push(sys_link);
            }
            Self {
                profile_dirs,
                current_system_link: PathBuf::from("/run/current-system"),
                booted_system_link: PathBuf::from("/run/booted-system"),
                user_profile_links,
            }
        } else {
            let synth_sys = paths.home.join("nix/var/nix/profiles");
            profile_dirs.push(synth_sys.clone());
            user_profile_links.push(synth_sys.join("system"));
            Self {
                profile_dirs,
                current_system_link: paths.home.join("run/current-system"),
                booted_system_link: paths.home.join("run/booted-system"),
                user_profile_links,
            }
        }
    }
}

/// A single Nix profile generation symlink discovered under a Nix profile directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NixGenerationEntry {
    pub profile_dir: PathBuf,
    pub profile_name: String,
    pub generation: u64,
    pub symlink_path: PathBuf,
    pub store_target: Option<PathBuf>,
    pub rank_newest_first: usize,
    pub is_latest_n_kept: bool,
    pub is_current_system: bool,
    pub is_booted_system: bool,
    pub is_active_user_profile: bool,
    pub prunable: bool,
    pub protection_reasons: Vec<String>,
}

/// Parses a Nix generation symlink filename like `"system-100-link"` or `"home-manager-42-link"`
/// into `(profile_name, generation_number)`.
#[must_use]
pub fn parse_nix_generation_link_name(name: &str) -> Option<(String, u64)> {
    let stem = name.strip_suffix("-link")?;
    let dash = stem.rfind('-')?;
    let profile = &stem[..dash];
    let gen_str = &stem[dash + 1..];
    if profile.is_empty() || gen_str.is_empty() || !gen_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let gen_num = gen_str.parse::<u64>().ok()?;
    Some((profile.to_string(), gen_num))
}

fn collect_symlink_chain_targets(link_path: &Path) -> HashSet<PathBuf> {
    let mut targets = HashSet::new();
    let mut cur = link_path.to_path_buf();
    for _ in 0..16 {
        let norm = normalize_lexical_path(&cur);
        targets.insert(norm.clone());
        if let Ok(canon) = std::fs::canonicalize(&cur) {
            targets.insert(canon);
        }
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            break;
        };
        if !meta.file_type().is_symlink() {
            break;
        }
        let Ok(raw_target) = std::fs::read_link(&cur) else {
            break;
        };
        let next = if raw_target.is_absolute() {
            raw_target
        } else if let Some(parent) = cur.parent() {
            parent.join(raw_target)
        } else {
            raw_target
        };
        let next_norm = normalize_lexical_path(&next);
        if !targets.insert(next_norm.clone()) {
            break;
        }
        cur = next_norm;
    }
    targets
}

fn generation_matches_protected_set(gen_path: &Path, protected: &HashSet<PathBuf>) -> bool {
    if protected.is_empty() {
        return false;
    }
    let gen_targets = collect_symlink_chain_targets(gen_path);
    gen_targets.iter().any(|p| protected.contains(p))
}

/// Scans Nix profile generations under `paths` using `keep_latest_n`, strictly protecting
/// `/run/current-system`, `/run/booted-system`, and active user profile symlink targets.
#[must_use]
pub fn scan_nix_generations(
    paths: &StandardPaths,
    keep_latest_n: usize,
) -> Vec<NixGenerationEntry> {
    let roots = NixProfileRoots::for_paths(paths);
    scan_nix_generations_with_roots(&roots, keep_latest_n)
}

/// Variant of [`scan_nix_generations`] accepting explicit [`NixProfileRoots`] for deterministic tests.
#[must_use]
pub fn scan_nix_generations_with_roots(
    roots: &NixProfileRoots,
    keep_latest_n: usize,
) -> Vec<NixGenerationEntry> {
    let current_system_targets = collect_symlink_chain_targets(&roots.current_system_link);
    let booted_system_targets = collect_symlink_chain_targets(&roots.booted_system_link);

    let mut active_user_targets = HashSet::new();
    for link in &roots.user_profile_links {
        active_user_targets.extend(collect_symlink_chain_targets(link));
    }

    // Also inspect non-generation `<profile>` symlinks inside each profile_dir (e.g. `profile` -> `profile-10-link`).
    let mut seen_dirs = HashSet::new();
    let mut discovered_dirs = Vec::new();
    for dir in &roots.profile_dirs {
        if !is_real_dir(dir) {
            continue;
        }
        let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| normalize_lexical_path(dir));
        if seen_dirs.insert(canon) {
            discovered_dirs.push(dir.clone());
        }
    }

    let mut raw_gens = Vec::new();
    for profile_dir in &discovered_dirs {
        let Ok(entries) = std::fs::read_dir(profile_dir) else {
            continue;
        };
        let mut paths_in_dir: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths_in_dir.sort();

        for p in &paths_in_dir {
            let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if parse_nix_generation_link_name(fname).is_none()
                && std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
            {
                active_user_targets.extend(collect_symlink_chain_targets(p));
            }
        }

        for p in paths_in_dir {
            let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some((profile_name, generation)) = parse_nix_generation_link_name(fname) else {
                continue;
            };
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.file_type().is_symlink() {
                continue;
            }

            let store_target = std::fs::canonicalize(&p)
                .ok()
                .or_else(|| std::fs::read_link(&p).ok());

            let is_current_system = generation_matches_protected_set(&p, &current_system_targets);
            let is_booted_system = generation_matches_protected_set(&p, &booted_system_targets);
            let is_active_user_profile = generation_matches_protected_set(&p, &active_user_targets);

            let mut protection_reasons = Vec::new();
            if is_current_system {
                protection_reasons.push("Protected: /run/current-system target".to_string());
            }
            if is_booted_system {
                protection_reasons.push("Protected: /run/booted-system target".to_string());
            }
            if is_active_user_profile {
                protection_reasons.push("Protected: active Nix profile symlink target".to_string());
            }

            raw_gens.push(NixGenerationEntry {
                profile_dir: profile_dir.clone(),
                profile_name,
                generation,
                symlink_path: p,
                store_target,
                rank_newest_first: 0,
                is_latest_n_kept: false,
                is_current_system,
                is_booted_system,
                is_active_user_profile,
                prunable: false,
                protection_reasons,
            });
        }
    }

    let mut grouped: BTreeMap<(PathBuf, String), Vec<usize>> = BTreeMap::new();
    for (idx, g) in raw_gens.iter().enumerate() {
        grouped
            .entry((g.profile_dir.clone(), g.profile_name.clone()))
            .or_default()
            .push(idx);
    }

    for (_key, mut indices) in grouped {
        indices.sort_by(|&ia, &ib| {
            raw_gens[ib]
                .generation
                .cmp(&raw_gens[ia].generation)
                .then_with(|| raw_gens[ia].symlink_path.cmp(&raw_gens[ib].symlink_path))
        });
        for (rank, idx) in indices.into_iter().enumerate() {
            let entry = &mut raw_gens[idx];
            entry.rank_newest_first = rank;
            entry.is_latest_n_kept = rank < keep_latest_n;
            if entry.is_latest_n_kept {
                entry.protection_reasons.push(format!(
                    "Kept by Keep-Latest-{} policy (rank #{})",
                    keep_latest_n,
                    rank + 1
                ));
            }
            let system_protected =
                entry.is_current_system || entry.is_booted_system || entry.is_active_user_profile;
            entry.prunable = !entry.is_latest_n_kept && !system_protected;
        }
    }

    raw_gens.sort_by(|a, b| {
        a.profile_dir
            .cmp(&b.profile_dir)
            .then_with(|| a.profile_name.cmp(&b.profile_name))
            .then_with(|| b.generation.cmp(&a.generation))
    });
    raw_gens
}

/// Converts discovered Nix profile generations under `roots` into [`SdkVersionedEntry`] records.
pub fn collect_nix_retention_candidates(
    roots: &NixProfileRoots,
    keep_latest_n: usize,
    cancel: &CancellationToken,
) -> Result<Vec<SdkVersionedEntry>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let gens = scan_nix_generations_with_roots(roots, keep_latest_n);
    let mut entries = Vec::with_capacity(gens.len());

    for g in gens {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let is_protected_by_system_link =
            g.is_current_system || g.is_booted_system || g.is_active_user_profile;
        let profile_base = g.profile_dir.join(&g.profile_name);
        entries.push(SdkVersionedEntry {
            id: make_item_id("dev.sdk_retention.nix", &g.symlink_path.to_string_lossy()),
            family: SdkFamily::NixGeneration,
            group: format!("{}:{}", g.profile_dir.display(), g.profile_name),
            label: format!("Nix {} generation {}", g.profile_name, g.generation),
            version: g.generation.to_string(),
            allowed_root: Some(g.profile_dir),
            path: g.symlink_path,
            size_bytes: 0,
            file_count: 1,
            rank_newest_first: g.rank_newest_first,
            is_latest_n_kept: g.is_latest_n_kept,
            is_protected_by_process: false,
            is_protected_by_system_link,
            protected_reasons: g.protection_reasons,
            active_pids: Vec::new(),
            prunable: g.prunable,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "nix-env".to_string(),
                args: vec![
                    "--profile".to_string(),
                    profile_base.to_string_lossy().into_owned(),
                    "--delete-generations".to_string(),
                    g.generation.to_string(),
                ],
            },
        });
    }

    apply_keep_latest_n_retention(&mut entries, keep_latest_n);
    Ok(entries)
}

const RUSTUP_PROCESS_GUARDS: &[&str] = &[
    "rustup",
    "rustup.exe",
    "cargo",
    "cargo.exe",
    "rustc",
    "rustc.exe",
];

/// Built-in cleaner module surfacing hardlink-deduplicated toolchain inventory progress and
/// safely cleaning Rustup toolchain download archives without touching active toolchains or
/// content-addressable package stores already owned by language-specific cleaners.
pub struct ToolchainsCleaner;

#[async_trait]
impl CleanerModule for ToolchainsCleaner {
    fn governed_roots(&self, ctx: &ScanContext<'_>) -> Vec<PathBuf> {
        let mut roots = resolve_env_override_paths("RUSTUP_HOME", "toolchains", &ctx.paths.home);
        for tmpl in [
            "~/.rustup/toolchains",
            "/nix/store",
            "~/.nix-profile",
            "/nix/var/nix/profiles",
        ] {
            if let Some(p) = ctx.paths.expand_template(tmpl) {
                roots.push(p);
            }
        }
        roots
    }

    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.toolchains".to_string(),
            name: "Toolchain & CAS Downloads".to_string(),
            description: "Inspects hardlink-deduplicated toolchain stores (Cargo, Rustup, Nix, mise, pnpm, uv) and cleans Rustup download archives".to_string(),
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
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let processes = list_processes_blocking_safe(ctx.inspector)?;
        let guard_process_names: Vec<String> = RUSTUP_PROCESS_GUARDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let active_pids = matching_process_pids(&processes, &guard_process_names);
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes, has_inventory) = run_blocking_scan(move || {
            let inventory = scan_toolchains_inventory(&paths, &cancel_bg);
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }

            let mut candidate_dirs =
                resolve_env_override_paths("RUSTUP_HOME", "downloads", &paths.home);
            if let Some(default_dl) = paths.expand_template("~/.rustup/downloads") {
                candidate_dirs.push(default_dl);
            }

            let prot_ctx = shared_protected_scan_context(&paths);
            let mut seen = HashSet::new();
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for dir in candidate_dirs {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let key = normalize_lexical_path(&dir);
                if !seen.insert(key) || !is_real_dir(&dir) || is_excluded(&dir, &excludes) {
                    continue;
                }
                let Some((size_bytes, file_count)) =
                    measure_dir_if_safe_for_clean(&dir, &prot_ctx, &cancel_bg)?
                else {
                    continue;
                };
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }
                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);
                let risk = if active_pids.is_empty() {
                    RiskLevel::Safe
                } else {
                    RiskLevel::Caution
                };
                items.push(CleanItem {
                    id: make_item_id("dev.toolchains", &dir.to_string_lossy()),
                    cleaner_id: "dev.toolchains".to_string(),
                    label: "Rustup Download Cache".to_string(),
                    allowed_root: dir.parent().map(Path::to_path_buf),
                    path: dir,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::DevGlobal,
                    risk,
                    method: CleanMethod::FileDelete,
                    selected_by_default: active_pids.is_empty(),
                    requires_elevation: None,
                    active_pids: active_pids.clone(),
                    activity: None,
                    guard_process_names: guard_process_names.clone(),
                    guard_app_label: Some("Rustup Toolchain".to_string()),
                    notes: Some(
                        "Cached Rustup download archives (safe to delete; installed toolchains remain untouched)".to_string(),
                    ),
                });
            }

            let has_inventory = !inventory.entries.is_empty() || inventory.total_dedup_bytes > 0;
            Ok((items, total_files, total_bytes, has_inventory))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 || has_inventory {
            emit_progress(ctx, "dev.toolchains", total_files, total_bytes);
        }

        Ok(items)
    }
}

/// Kind of project/developer pin recorded in `/nix/var/nix/gcroots/auto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NixGcRootPinKind {
    Direnv,
    Devenv,
    Devbox,
    Lorri,
    ResultSymlink,
    Other,
}

/// Attribution entry explaining how a Nix auto GC root keeps a `/nix/store` path alive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NixGcRootPin {
    pub gcroot_link: PathBuf,
    pub target_path: PathBuf,
    pub project_dir: Option<PathBuf>,
    pub pin_kind: NixGcRootPinKind,
    pub store_path: Option<PathBuf>,
    pub store_bytes: u64,
    pub target_exists: bool,
    pub explanation: String,
}

/// Aggregated report from [`scan_nix_gcroot_pins`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NixGcRootPinReport {
    pub gcroots_dir: PathBuf,
    pub pins: Vec<NixGcRootPin>,
    pub total_pinned_store_bytes: u64,
    pub dangling_pins: usize,
}

/// Inspects `/nix/var/nix/gcroots/auto` to attribute which `.direnv`, `.devenv`, `.devbox`,
/// `lorri`, or `result` project directories pin `/nix/store` paths.
pub fn scan_nix_gcroot_pins(cancel: &CancellationToken) -> NixGcRootPinReport {
    scan_nix_gcroot_pins_with_roots(
        Path::new("/nix/var/nix/gcroots/auto"),
        Some(Path::new("/nix/store")),
        cancel,
    )
}

/// Testable variant of [`scan_nix_gcroot_pins`] accepting explicit `gcroots_dir` and
/// optional `nix_store_root`.
pub fn scan_nix_gcroot_pins_with_roots(
    gcroots_dir: &Path,
    nix_store_root: Option<&Path>,
    cancel: &CancellationToken,
) -> NixGcRootPinReport {
    let mut report = NixGcRootPinReport {
        gcroots_dir: gcroots_dir.to_path_buf(),
        ..Default::default()
    };
    if cancel.is_cancelled() || !is_real_dir(gcroots_dir) {
        return report;
    }

    let Ok(rd) = std::fs::read_dir(gcroots_dir) else {
        return report;
    };
    let mut links: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    links.sort();

    let mut seen_store_paths = HashSet::new();

    for gcroot_link in links {
        if cancel.is_cancelled() {
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(&gcroot_link) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let Ok(raw_target) = std::fs::read_link(&gcroot_link) else {
            continue;
        };
        let target_path = if raw_target.is_absolute() {
            normalize_lexical_path(&raw_target)
        } else {
            normalize_lexical_path(&gcroots_dir.join(raw_target))
        };

        let target_exists = std::fs::symlink_metadata(&target_path).is_ok();
        let (pin_kind, project_dir) = classify_nix_pin_target(&target_path);

        let chain = collect_symlink_chain_targets(&target_path);
        let store_path = chain.into_iter().find(|p| {
            nix_store_root.map_or_else(
                || p.starts_with("/nix/store"),
                |root| {
                    let norm_root = normalize_lexical_path(root);
                    p.starts_with(&norm_root) && *p != norm_root
                },
            )
        });

        let store_bytes = if let Some(sp) = &store_path
            && (is_real_dir(sp) || std::fs::symlink_metadata(sp).is_ok_and(|m| m.is_file()))
        {
            measure_path_hardlink_stats(sp, cancel)
                .map(|s| s.dedup_bytes)
                .unwrap_or(0)
        } else {
            0
        };

        if !target_exists {
            report.dangling_pins = report.dangling_pins.saturating_add(1);
        }
        if let Some(sp) = &store_path
            && seen_store_paths.insert(sp.clone())
        {
            report.total_pinned_store_bytes =
                report.total_pinned_store_bytes.saturating_add(store_bytes);
        }

        let kind_label = match pin_kind {
            NixGcRootPinKind::Direnv => ".direnv",
            NixGcRootPinKind::Devenv => ".devenv",
            NixGcRootPinKind::Devbox => ".devbox",
            NixGcRootPinKind::Lorri => "lorri",
            NixGcRootPinKind::ResultSymlink => "result symlink",
            NixGcRootPinKind::Other => "GC root",
        };
        let proj_str = project_dir
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| target_path.display().to_string());
        let store_str = store_path
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(unresolved store path)".to_string());
        let explanation = if target_exists {
            format!("{kind_label} in '{proj_str}' pins {store_str}")
        } else {
            format!(
                "dangling {kind_label} pin '{proj_str}' (target removed; reclaimable via nix-collect-garbage)"
            )
        };

        report.pins.push(NixGcRootPin {
            gcroot_link,
            target_path,
            project_dir,
            pin_kind,
            store_path,
            store_bytes,
            target_exists,
            explanation,
        });
    }

    report.pins.sort_by(|a, b| {
        b.store_bytes
            .cmp(&a.store_bytes)
            .then_with(|| a.target_path.cmp(&b.target_path))
    });
    report
}

fn classify_nix_pin_target(target_path: &Path) -> (NixGcRootPinKind, Option<PathBuf>) {
    let mut prefix = PathBuf::new();
    for comp in target_path.components() {
        let seg = comp.as_os_str().to_string_lossy();
        match seg.as_ref() {
            ".direnv" => {
                return (
                    NixGcRootPinKind::Direnv,
                    (!prefix.as_os_str().is_empty()).then_some(prefix),
                );
            }
            ".devenv" => {
                return (
                    NixGcRootPinKind::Devenv,
                    (!prefix.as_os_str().is_empty()).then_some(prefix),
                );
            }
            ".devbox" => {
                return (
                    NixGcRootPinKind::Devbox,
                    (!prefix.as_os_str().is_empty()).then_some(prefix),
                );
            }
            "lorri" => {
                return (
                    NixGcRootPinKind::Lorri,
                    (!prefix.as_os_str().is_empty()).then_some(prefix),
                );
            }
            _ => prefix.push(comp),
        }
    }

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if file_name == "result" || file_name.starts_with("result-") {
        return (
            NixGcRootPinKind::ResultSymlink,
            target_path.parent().map(Path::to_path_buf),
        );
    }
    (
        NixGcRootPinKind::Other,
        target_path.parent().map(Path::to_path_buf),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn toolchains_cleaner_governs_toolchains_and_cleans_only_rustup_downloads() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let toolchains_dir = tmp.path().join(".rustup/toolchains/stable");
        let downloads_dir = tmp.path().join(".rustup/downloads");
        std::fs::create_dir_all(&toolchains_dir).expect("mkdir toolchains");
        std::fs::create_dir_all(&downloads_dir).expect("mkdir downloads");
        std::fs::write(toolchains_dir.join("rustc"), vec![b't'; 8192]).expect("write toolchain");
        std::fs::write(downloads_dir.join("archive.tar.xz"), vec![b'd'; 8192])
            .expect("write download");

        let profile = broomie_platform::PlatformProfile {
            os: broomie_platform::OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = broomie_platform::MockProcessBackend::default();
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };
        let cancel = CancellationToken::new();

        let governed = ToolchainsCleaner.governed_roots(&ctx);
        assert!(governed.contains(&tmp.path().join(".rustup/toolchains")));
        assert!(governed.contains(&PathBuf::from("/nix/store")));

        let items = ToolchainsCleaner.scan(&ctx, &cancel).await.expect("scan");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].cleaner_id, "dev.toolchains");
        assert_eq!(items[0].path, downloads_dir);
    }
}
