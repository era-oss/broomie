//! Hardlink-Aware Toolchain & Content-Addressable Store (CAS) Summary (`F08`).
//!
//! Measures Cargo, Rustup, Nix, mise, pnpm, and uv stores using [`measure_path_dedup_inodes`]
//! so hardlinked CAS stores (`pnpm`, `uv`, Nix) report true deduplicated disk consumption
//! alongside apparent sizes and hardlink savings.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::resolve_env_override_paths;
use crate::fs_util::{is_real_dir, make_item_id, measure_path_hardlink_stats};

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
    let total_hardlink_saved_bytes = total_apparent_bytes.saturating_sub(total_dedup_bytes);

    ToolchainInventory {
        entries,
        total_apparent_bytes,
        total_dedup_bytes,
        total_hardlink_saved_bytes,
    }
}
