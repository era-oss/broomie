use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{
    ElevationPlan, OsKind, PackageManager, PlatformProfile, PrivilegeLevel, StandardPaths,
    SupportStatus,
};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_program_in_path, make_item_id, measure_path, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Linux-specific system and package manager cache cleaner.
pub struct LinuxSystemCleaner;

/// Pure candidate descriptor for Linux system cleaners (testable without side effects).
#[derive(Debug, Clone)]
pub struct LinuxCandidate {
    pub id_suffix: String,
    pub label: String,
    pub path: PathBuf,
    pub allowed_root: Option<PathBuf>,
    pub risk: RiskLevel,
    pub method: CleanMethod,
    pub requires_elevation: Option<ElevationPlan>,
    pub notes: Option<String>,
}

/// Builds Linux system cleaner candidates from [`PlatformProfile`] and [`StandardPaths`].
pub fn collect_linux_candidates(
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Vec<LinuxCandidate> {
    collect_linux_candidates_with_paccache(profile, paths, is_program_in_path("paccache"))
}

/// Builds Linux system cleaner candidates with explicit `paccache` availability for deterministic testing.
pub fn collect_linux_candidates_with_paccache(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    has_paccache: bool,
) -> Vec<LinuxCandidate> {
    if !matches!(profile.os, OsKind::Linux(_)) {
        return Vec::new();
    }

    let needs_elev = profile.privilege != PrivilegeLevel::Root;
    let mut candidates = Vec::new();

    // systemd-journal
    let journal_path = PathBuf::from("/var/log/journal");
    if journal_path.exists() {
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "journalctl",
                &["--vacuum-time=7d"],
                "Vacuum systemd journal logs older than 7 days",
            )
        } else {
            None
        };
        candidates.push(LinuxCandidate {
            id_suffix: "journalctl".to_string(),
            label: "systemd Journal Logs (>7d)".to_string(),
            path: journal_path.clone(),
            allowed_root: None,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "journalctl".to_string(),
                args: vec!["--vacuum-time=7d".to_string()],
            },
            requires_elevation: elevation,
            notes: Some("Uses journalctl --vacuum-time=7d".to_string()),
        });

        let size_elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "journalctl",
                &["--vacuum-size=500M"],
                "Cap systemd journal logs to 500M",
            )
        } else {
            None
        };
        candidates.push(LinuxCandidate {
            id_suffix: "journalctl_size".to_string(),
            label: "systemd Journal Logs (>500M cap)".to_string(),
            path: journal_path,
            allowed_root: None,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "journalctl".to_string(),
                args: vec!["--vacuum-size=500M".to_string()],
            },
            requires_elevation: size_elevation,
            notes: Some("Uses journalctl --vacuum-size=500M".to_string()),
        });
    }

    // systemd-coredump
    let coredump_path = PathBuf::from("/var/lib/systemd/coredump");
    if coredump_path.is_dir() {
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "find",
                &["/var/lib/systemd/coredump", "-mindepth", "1", "-delete"],
                "Clear systemd coredump archives",
            )
        } else {
            None
        };
        candidates.push(LinuxCandidate {
            id_suffix: "coredump".to_string(),
            label: "systemd Coredumps".to_string(),
            path: coredump_path,
            allowed_root: None,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "find".to_string(),
                args: vec![
                    "/var/lib/systemd/coredump".to_string(),
                    "-mindepth".to_string(),
                    "1".to_string(),
                    "-delete".to_string(),
                ],
            },
            requires_elevation: elevation,
            notes: Some("Clears archived coredumps while preserving directory".to_string()),
        });
    }

    // pacman
    if profile.has_pkg_manager(PackageManager::Pacman) {
        let pkg_cache = PathBuf::from("/var/cache/pacman/pkg");
        if pkg_cache.exists() {
            if has_paccache {
                let paccache_elev = if needs_elev {
                    ElevationPlan::for_command(
                        profile,
                        "paccache",
                        &["-r", "-k", "2"],
                        "Prune pacman cache keeping 2 recent versions",
                    )
                } else {
                    None
                };
                candidates.push(LinuxCandidate {
                    id_suffix: "paccache".to_string(),
                    label: "Pacman Cache (keep 2 versions via paccache)".to_string(),
                    path: pkg_cache.clone(),
                    allowed_root: None,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::CliCommand {
                        program: "paccache".to_string(),
                        args: vec!["-r".to_string(), "-k".to_string(), "2".to_string()],
                    },
                    requires_elevation: paccache_elev,
                    notes: Some(
                        "Conservative prune keeping 2 recent package versions for rollback (paccache -r -k 2)"
                            .to_string(),
                    ),
                });
            }

            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "pacman",
                    &["-Sc", "--noconfirm"],
                    "Clean uninstalled pacman package cache",
                )
            } else {
                None
            };
            candidates.push(LinuxCandidate {
                id_suffix: "pacman".to_string(),
                label: "Pacman Package Cache".to_string(),
                path: pkg_cache,
                allowed_root: None,
                risk: RiskLevel::Moderate,
                method: CleanMethod::CliCommand {
                    program: "pacman".to_string(),
                    args: vec!["-Sc".to_string(), "--noconfirm".to_string()],
                },
                requires_elevation: elevation,
                notes: Some("Runs pacman -Sc --noconfirm".to_string()),
            });
        }
    }

    // yay AUR cache (user-owned)
    if profile.has_pkg_manager(PackageManager::Yay)
        && let Some(yay_cache) = paths.expand_template("~/.cache/yay")
        && yay_cache.exists()
    {
        candidates.push(LinuxCandidate {
            id_suffix: "yay".to_string(),
            label: "yay AUR Build Cache".to_string(),
            allowed_root: yay_cache.parent().map(Path::to_path_buf),
            path: yay_cache,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            requires_elevation: None,
            notes: None,
        });
    }

    // paru AUR cache (user-owned)
    if profile.has_pkg_manager(PackageManager::Paru)
        && let Some(paru_cache) = paths.expand_template("~/.cache/paru/clone")
        && paru_cache.exists()
    {
        candidates.push(LinuxCandidate {
            id_suffix: "paru".to_string(),
            label: "paru AUR Clone Cache".to_string(),
            allowed_root: paru_cache.parent().map(Path::to_path_buf),
            path: paru_cache,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            requires_elevation: None,
            notes: None,
        });
    }

    // apt
    if profile.has_pkg_manager(PackageManager::Apt) {
        let apt_cache = PathBuf::from("/var/cache/apt/archives");
        if apt_cache.exists() {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "apt-get",
                    &["clean"],
                    "Clean APT downloaded package archives",
                )
            } else {
                None
            };
            candidates.push(LinuxCandidate {
                id_suffix: "apt".to_string(),
                label: "APT Package Cache".to_string(),
                path: apt_cache,
                allowed_root: None,
                risk: RiskLevel::Safe,
                method: CleanMethod::CliCommand {
                    program: "apt-get".to_string(),
                    args: vec!["clean".to_string()],
                },
                requires_elevation: elevation,
                notes: Some("Runs apt-get clean".to_string()),
            });
        }
    }

    // dnf
    if profile.has_pkg_manager(PackageManager::Dnf) {
        let dnf_cache = if Path::new("/var/cache/libdnf5").exists() {
            PathBuf::from("/var/cache/libdnf5")
        } else {
            PathBuf::from("/var/cache/dnf")
        };
        if dnf_cache.exists() {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "dnf",
                    &["clean", "all"],
                    "Clean DNF metadata and package cache",
                )
            } else {
                None
            };
            candidates.push(LinuxCandidate {
                id_suffix: "dnf".to_string(),
                label: "DNF Package Cache".to_string(),
                path: dnf_cache,
                allowed_root: None,
                risk: RiskLevel::Safe,
                method: CleanMethod::CliCommand {
                    program: "dnf".to_string(),
                    args: vec!["clean".to_string(), "all".to_string()],
                },
                requires_elevation: elevation,
                notes: Some("Runs dnf clean all".to_string()),
            });
        }
    }

    // flatpak
    if profile.has_pkg_manager(PackageManager::Flatpak) {
        if let Some(user_flatpak) = paths
            .expand_template("~/.local/share/flatpak")
            .filter(|p| p.exists())
        {
            candidates.push(LinuxCandidate {
                id_suffix: "flatpak_user".to_string(),
                label: "Flatpak Unused User Runtimes".to_string(),
                path: user_flatpak,
                allowed_root: None,
                risk: RiskLevel::Moderate,
                method: CleanMethod::CliCommand {
                    program: "flatpak".to_string(),
                    args: vec![
                        "uninstall".to_string(),
                        "--user".to_string(),
                        "--unused".to_string(),
                        "-y".to_string(),
                    ],
                },
                requires_elevation: None,
                notes: Some("Runs flatpak uninstall --user --unused -y".to_string()),
            });
        }

        let sys_flatpak = PathBuf::from("/var/lib/flatpak");
        if sys_flatpak.exists() {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "flatpak",
                    &["uninstall", "--system", "--unused", "-y"],
                    "Remove unused system Flatpak runtimes",
                )
            } else {
                None
            };
            candidates.push(LinuxCandidate {
                id_suffix: "flatpak".to_string(),
                label: "Flatpak Unused System Runtimes".to_string(),
                path: sys_flatpak,
                allowed_root: None,
                risk: RiskLevel::Moderate,
                method: CleanMethod::CliCommand {
                    program: "flatpak".to_string(),
                    args: vec![
                        "uninstall".to_string(),
                        "--system".to_string(),
                        "--unused".to_string(),
                        "-y".to_string(),
                    ],
                },
                requires_elevation: elevation,
                notes: Some("Runs flatpak uninstall --system --unused -y".to_string()),
            });
        }
    }

    // snap
    if profile.has_pkg_manager(PackageManager::Snap) {
        let snap_cache = PathBuf::from("/var/lib/snapd/cache");
        if snap_cache.exists() {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "find",
                    &["/var/lib/snapd/cache", "-mindepth", "1", "-delete"],
                    "Clear Snap daemon package cache",
                )
            } else {
                None
            };
            candidates.push(LinuxCandidate {
                id_suffix: "snap".to_string(),
                label: "Snap Package Cache".to_string(),
                path: snap_cache,
                allowed_root: None,
                risk: RiskLevel::Safe,
                method: CleanMethod::CliCommand {
                    program: "find".to_string(),
                    args: vec![
                        "/var/lib/snapd/cache".to_string(),
                        "-mindepth".to_string(),
                        "1".to_string(),
                        "-delete".to_string(),
                    ],
                },
                requires_elevation: elevation,
                notes: Some("Clears snapd cache files while preserving directory".to_string()),
            });
        }
    }

    // nix
    if profile.has_pkg_manager(PackageManager::Nix) {
        let nix_store = PathBuf::from("/nix/store");
        if nix_store.exists() {
            candidates.push(LinuxCandidate {
                id_suffix: "nix".to_string(),
                label: "Nix Store Garbage Collection".to_string(),
                path: nix_store,
                allowed_root: None,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "nix-collect-garbage".to_string(),
                    args: vec!["-d".to_string()],
                },
                requires_elevation: None,
                notes: Some("Runs nix-collect-garbage -d (deletes old generations)".to_string()),
            });
        }
    }

    candidates
}

#[async_trait]
impl CleanerModule for LinuxSystemCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.linux".to_string(),
            name: "Linux System & Package Caches".to_string(),
            description:
                "systemd journal, coredumps, and pacman/yay/paru/apt/dnf/flatpak/snap/nix caches"
                    .to_string(),
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        match &profile.os {
            OsKind::Linux(_) => SupportStatus::Supported,
            _ => SupportStatus::Unavailable {
                reason: "Linux system cleaner only applies on Linux".to_string(),
            },
        }
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let profile = ctx.profile.clone();
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let candidates = collect_linux_candidates(&profile, &paths);
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for cand in candidates {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if is_excluded(&cand.path, &excludes) {
                    continue;
                }

                let (size_bytes, file_count) =
                    if matches!(cand.method, CleanMethod::CliCommand { .. })
                        && cand.path == Path::new("/nix/store")
                    {
                        // Avoid walking the entire /nix/store during scan.
                        (0, 1)
                    } else if matches!(cand.id_suffix.as_str(), "flatpak" | "flatpak_user")
                        || cand.path.join("repo").join("objects").is_dir()
                    {
                        // Avoid walking 100k+ OSTree objects in `repo/objects`; inspect summary/metadata only.
                        measure_ostree_or_flatpak_summary(&cand.path, &cancel_bg)?
                    } else {
                        measure_path(&cand.path, &cancel_bg)?
                    };

                let permission_gated =
                    cand.requires_elevation.is_some() && std::fs::read_dir(&cand.path).is_err();

                if size_bytes == 0 && file_count == 0 && !permission_gated {
                    continue;
                }

                let file_count = if file_count == 0 && permission_gated {
                    1
                } else {
                    file_count
                };

                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);

                let selected_by_default =
                    cand.requires_elevation.is_none() && cand.risk == RiskLevel::Safe;

                items.push(CleanItem {
                    id: make_item_id("system.linux", &cand.id_suffix),
                    cleaner_id: "system.linux".to_string(),
                    label: cand.label,
                    path: cand.path,
                    allowed_root: cand.allowed_root,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::System,
                    risk: cand.risk,
                    method: cand.method,
                    selected_by_default,
                    requires_elevation: cand.requires_elevation,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: cand.notes,
                });
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.linux", total_files, total_bytes);
        }

        Ok(items)
    }
}

fn measure_ostree_or_flatpak_summary(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<(u64, u64), CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return Ok((0, 0));
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Ok((0, 0));
    }

    let mut summary_bytes: u64 = 0;
    let mut entry_count: u64 = 0;

    let repo_dir = root.join("repo");
    for rel in ["summary", "config"] {
        let meta_path = repo_dir.join(rel);
        if let Ok(m) = std::fs::symlink_metadata(&meta_path)
            && !m.file_type().is_symlink()
            && m.is_file()
        {
            summary_bytes = summary_bytes.saturating_add(m.len());
            entry_count = entry_count.saturating_add(1);
        }
    }

    let tmp_dir = repo_dir.join("tmp");
    if let Ok(entries) = std::fs::read_dir(&tmp_dir) {
        for entry in entries.flatten().take(256) {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            if let Ok(m) = std::fs::symlink_metadata(entry.path())
                && !m.file_type().is_symlink()
                && m.is_file()
            {
                summary_bytes = summary_bytes.saturating_add(m.len());
                entry_count = entry_count.saturating_add(1);
            }
        }
    }

    for sub in ["app", "runtime"] {
        if let Ok(entries) = std::fs::read_dir(root.join(sub)) {
            for entry in entries.flatten().take(512) {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let _ = entry;
                entry_count = entry_count.saturating_add(1);
            }
        }
    }

    if entry_count == 0 && repo_dir.join("objects").is_dir() {
        entry_count = 1;
    }

    Ok((summary_bytes, entry_count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ostree_summary_skips_objects_walk_and_reads_metadata() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().join("flatpak");
        let objects = root.join("repo/objects/ab");
        std::fs::create_dir_all(&objects).unwrap();
        std::fs::write(objects.join("deadbeef.file"), vec![1u8; 65_536]).unwrap();
        std::fs::write(root.join("repo/summary"), vec![2u8; 512]).unwrap();
        std::fs::create_dir_all(root.join("app/org.example.App")).unwrap();

        let cancel = CancellationToken::new();
        let (bytes, count) = measure_ostree_or_flatpak_summary(&root, &cancel).unwrap();
        assert_eq!(bytes, 512, "must not walk repo/objects");
        assert!(count >= 2);
    }
}
