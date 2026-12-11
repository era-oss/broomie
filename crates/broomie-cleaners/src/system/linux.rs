use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use broomie_platform::{
    ElevationPlan, OsKind, PackageManager, PlatformProfile, PrivilegeLevel, StandardPaths,
    SupportStatus, run_command_bounded,
};
use tokio_util::sync::CancellationToken;

use crate::dev::toolchains::{
    NixGenerationEntry, NixProfileRoots, scan_nix_generations_with_roots,
};
use crate::error::CleanerError;
#[cfg(unix)]
use crate::fs_util::current_unix_uid;
use crate::fs_util::{
    MIN_TEMP_ENTRY_AGE, VAR_TMP_MIN_ENTRY_AGE, canonicalize_with_existing_prefix, emit_progress,
    is_ephemeral_cache_git_path, is_excluded, is_program_in_path, is_protected_cleaner_target,
    is_protected_credential_or_env_component_name, is_real_dir, is_symlink_or_reparse_point,
    make_item_id, measure_dir_if_safe_for_clean, measure_path, measure_path_dedup_inodes,
    normalize_lexical_path, run_blocking_scan, run_walk_with_serial_fallback,
    shared_protected_scan_context,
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

/// Builds the systemd-coredump candidate targeting ONLY `core.*` files inside `coredump_dir`.
pub fn build_linux_coredump_candidate(
    profile: &PlatformProfile,
    coredump_dir: &Path,
) -> Option<LinuxCandidate> {
    if !matches!(profile.os, OsKind::Linux(_)) || !is_real_dir(coredump_dir) {
        return None;
    }
    let needs_elev = profile.privilege != PrivilegeLevel::Root;
    let dir_str = coredump_dir.to_string_lossy().into_owned();
    let args = vec![
        dir_str.clone(),
        "-mindepth".to_string(),
        "1".to_string(),
        "-maxdepth".to_string(),
        "1".to_string(),
        "-type".to_string(),
        "f".to_string(),
        "-name".to_string(),
        "core.*".to_string(),
        "-delete".to_string(),
    ];
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let elevation = if needs_elev {
        ElevationPlan::for_command(profile, "find", &arg_refs, "Clear systemd coredump files")
    } else {
        None
    };
    Some(LinuxCandidate {
        id_suffix: "coredump".to_string(),
        label: "systemd Coredump Files (core.*)".to_string(),
        path: coredump_dir.to_path_buf(),
        allowed_root: None,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "find".to_string(),
            args,
        },
        requires_elevation: elevation,
        notes: Some(
            "Clears only `core.*` coredump files inside /var/lib/systemd/coredump while preserving the directory"
                .to_string(),
        ),
    })
}

/// Measures ONLY immediate non-symlink `core.*` regular files inside `coredump_dir`.
pub fn measure_coredump_files(
    coredump_dir: &Path,
    cancel: &CancellationToken,
) -> Result<(u64, u64), CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    if !is_real_dir(coredump_dir) {
        return Ok((0, 0));
    }
    let Ok(entries) = std::fs::read_dir(coredump_dir) else {
        return Ok((0, 0));
    };
    let mut total_bytes = 0u64;
    let mut file_count = 0u64;
    for entry in entries.flatten() {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("core.") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        total_bytes = total_bytes.saturating_add(meta.len());
        file_count = file_count.saturating_add(1);
    }
    Ok((total_bytes, file_count))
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
    if is_real_dir(&journal_path) {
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

    // systemd-coredump (`core.*` files only; preserves /var/lib/systemd/coredump)
    if let Some(coredump_cand) =
        build_linux_coredump_candidate(profile, Path::new("/var/lib/systemd/coredump"))
    {
        candidates.push(coredump_cand);
    }

    // pacman
    if profile.has_pkg_manager(PackageManager::Pacman) {
        let pkg_cache = PathBuf::from("/var/cache/pacman/pkg");
        if is_real_dir(&pkg_cache) {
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
        && is_real_dir(&yay_cache)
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
        && is_real_dir(&paru_cache)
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
        if is_real_dir(&apt_cache) {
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
        let dnf_cache = if is_real_dir(Path::new("/var/cache/libdnf5")) {
            PathBuf::from("/var/cache/libdnf5")
        } else {
            PathBuf::from("/var/cache/dnf")
        };
        if is_real_dir(&dnf_cache) {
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
            .filter(|p| is_real_dir(p))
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
        if is_real_dir(&sys_flatpak) {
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
        if is_real_dir(&snap_cache) {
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
        if is_real_dir(&nix_store) {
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

    // GNOME Tracker3 / LocalSearch index cache (user-owned; triggers re-indexing if removed)
    let mut seen_tracker_roots = HashSet::new();
    for tmpl in ["$XDG_CACHE_HOME/tracker3", "~/.cache/tracker3"] {
        if let Some(tracker_cache) = paths.expand_template(tmpl)
            && is_real_dir(&tracker_cache)
            && let Ok(canon) = std::fs::canonicalize(&tracker_cache)
            && seen_tracker_roots.insert(canon)
        {
            candidates.push(LinuxCandidate {
                id_suffix: "tracker3".to_string(),
                label: "Tracker3 Search Index Cache".to_string(),
                allowed_root: tracker_cache.parent().map(Path::to_path_buf),
                path: tracker_cache,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                requires_elevation: None,
                notes: Some(
                    "GNOME Tracker3 / LocalSearch index cache; deleting triggers background re-indexing"
                        .to_string(),
                ),
            });
        }
    }

    if paths.is_real_home() {
        candidates.extend(collect_linux_extra_distro_candidates_with(
            profile,
            Path::new("/var/cache"),
        ));
    }

    candidates
}

/// Collects distro package manager cache candidates for `zypper`, `apk`, `xbps`,
/// `rpm-ostree`, and `bootc` under `var_cache_root` (typically `/var/cache`).
pub fn collect_linux_extra_distro_candidates_with(
    profile: &PlatformProfile,
    var_cache_root: &Path,
) -> Vec<LinuxCandidate> {
    if !matches!(profile.os, OsKind::Linux(_)) {
        return Vec::new();
    }
    let needs_elev = profile.privilege != PrivilegeLevel::Root;
    let specs: &[(&str, &str, &str, RiskLevel, &str)] = &[
        (
            "zypper",
            "zypp/packages",
            "Zypper RPM Package Cache",
            RiskLevel::Safe,
            "Clears Zypper downloaded RPM packages (/var/cache/zypp/packages)",
        ),
        (
            "apk",
            "apk",
            "Alpine apk Package Cache",
            RiskLevel::Safe,
            "Clears Alpine apk downloaded package cache (/var/cache/apk)",
        ),
        (
            "xbps",
            "xbps",
            "Void xbps Package Cache",
            RiskLevel::Moderate,
            "Clears Void Linux xbps cached package archives (/var/cache/xbps)",
        ),
        (
            "rpm_ostree",
            "rpm-ostree",
            "rpm-ostree Metadata & Package Cache",
            RiskLevel::Caution,
            "Clears rpm-ostree transient cache (/var/cache/rpm-ostree); deployments remain untouched",
        ),
        (
            "bootc",
            "bootc",
            "bootc Image & Staging Cache",
            RiskLevel::Caution,
            "Clears bootc transient cache (/var/cache/bootc); active deployments remain untouched",
        ),
    ];

    let mut out = Vec::new();
    for &(id_suffix, rel, label, risk, notes) in specs {
        let dir = var_cache_root.join(rel);
        if !is_real_dir(&dir) {
            continue;
        }
        let dir_str = dir.to_string_lossy().into_owned();
        let args = vec![
            dir_str.clone(),
            "-mindepth".to_string(),
            "1".to_string(),
            "-delete".to_string(),
        ];
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let elevation = if needs_elev {
            ElevationPlan::for_command(profile, "find", &arg_refs, label)
        } else {
            None
        };
        out.push(LinuxCandidate {
            id_suffix: id_suffix.to_string(),
            label: label.to_string(),
            path: dir,
            allowed_root: None,
            risk,
            method: CleanMethod::CliCommand {
                program: "find".to_string(),
                args,
            },
            requires_elevation: elevation,
            notes: Some(notes.to_string()),
        });
    }
    out
}

/// Collects `nh clean`-style Nix profile generation pruning candidates while strictly protecting
/// `/run/current-system`, `/run/booted-system`, and active user profile symlink targets.
#[must_use]
pub fn collect_nix_retention_candidates_for_linux(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    keep_latest_n: usize,
) -> Vec<LinuxCandidate> {
    let roots = NixProfileRoots::for_paths(paths);
    collect_nix_retention_candidates_with_roots(profile, &roots, keep_latest_n)
}

/// Variant of [`collect_nix_retention_candidates_for_linux`] accepting explicit [`NixProfileRoots`]
/// for deterministic testing of `/run/current-system`, `/run/booted-system`, and active profile links.
#[must_use]
pub fn collect_nix_retention_candidates_with_roots(
    profile: &PlatformProfile,
    roots: &NixProfileRoots,
    keep_latest_n: usize,
) -> Vec<LinuxCandidate> {
    if !matches!(profile.os, OsKind::Linux(_)) {
        return Vec::new();
    }

    let gens = scan_nix_generations_with_roots(roots, keep_latest_n);
    let prunable: Vec<_> = gens.into_iter().filter(|g| g.prunable).collect();
    if prunable.is_empty() {
        return Vec::new();
    }

    let needs_root_for_system = profile.privilege != PrivilegeLevel::Root;
    let has_nh = is_program_in_path("nh");
    let mut out = Vec::new();

    if has_nh {
        let keep_str = keep_latest_n.to_string();
        let any_system = prunable
            .iter()
            .any(|g| g.profile_dir.starts_with("/nix/var/nix/profiles"));
        let args = vec![
            "clean".to_string(),
            "all".to_string(),
            "--keep".to_string(),
            keep_str.clone(),
        ];
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let elevation = if any_system && needs_root_for_system {
            ElevationPlan::for_command(
                profile,
                "nh",
                &arg_refs,
                "Prune old Nix generations via nh clean",
            )
        } else {
            None
        };
        out.push(LinuxCandidate {
            id_suffix: "nix_nh_clean".to_string(),
            label: format!("Nix Generations (nh clean --keep {keep_str})"),
            path: PathBuf::from("/nix/store"),
            allowed_root: None,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "nh".to_string(),
                args,
            },
            requires_elevation: elevation,
            notes: Some(format!(
                "{} superseded Nix generation(s) eligible; preserves /run/current-system, /run/booted-system, active user profiles, and latest {keep_latest_n} generation(s)",
                prunable.len()
            )),
        });
    }

    // Group prunable generations by `(profile_dir, profile_name)` for targeted `nix-env` pruning.
    let mut by_profile: std::collections::BTreeMap<(PathBuf, String), Vec<u64>> =
        std::collections::BTreeMap::new();
    for g in &prunable {
        by_profile
            .entry((g.profile_dir.clone(), g.profile_name.clone()))
            .or_default()
            .push(g.generation);
    }

    for ((profile_dir, profile_name), mut gen_ids) in by_profile {
        gen_ids.sort_unstable();
        let profile_base = profile_dir.join(&profile_name);
        let mut args = vec![
            "--profile".to_string(),
            profile_base.to_string_lossy().into_owned(),
            "--delete-generations".to_string(),
        ];
        for id in &gen_ids {
            args.push(id.to_string());
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let is_system_profile = profile_dir.starts_with("/nix/var/nix/profiles");
        let elevation = if is_system_profile && needs_root_for_system {
            ElevationPlan::for_command(
                profile,
                "nix-env",
                &arg_refs,
                "Prune superseded Nix profile generations",
            )
        } else {
            None
        };
        let gen_preview: Vec<String> = gen_ids.iter().map(u64::to_string).collect();
        out.push(LinuxCandidate {
            id_suffix: format!(
                "nix_gen_{}_{}",
                profile_name,
                crate::fs_util::make_item_id("nix", &profile_base.to_string_lossy())
            ),
            label: format!(
                "Nix Profile '{}' Old Generations (keep {})",
                profile_name, keep_latest_n
            ),
            path: profile_base,
            allowed_root: None,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "nix-env".to_string(),
                args,
            },
            requires_elevation: elevation,
            notes: Some(format!(
                "Deletes superseded generation(s) [{}]; preserves /run/current-system, /run/booted-system, and active profile targets",
                gen_preview.join(", ")
            )),
        });
    }

    out
}

#[async_trait]
impl CleanerModule for LinuxSystemCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.linux".to_string(),
            name: "Linux System & Package Caches".to_string(),
            description:
                "systemd journal, coredumps, tracker3, and pacman/yay/paru/apt/dnf/flatpak/snap/nix caches"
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
        let keep_latest_n = ctx.keep_latest_sdk_count();
        let cancel_bg = cancel.clone();

        let nix_gens = if profile.has_pkg_manager(PackageManager::Nix) {
            let roots = NixProfileRoots::for_paths(&paths);
            scan_nix_generations_with_roots(&roots, keep_latest_n)
        } else {
            Vec::new()
        };

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let protected_ctx = shared_protected_scan_context(&paths);
            let mut candidates = collect_linux_candidates(&profile, &paths);
            if profile.has_pkg_manager(PackageManager::Nix) {
                candidates.extend(collect_nix_retention_candidates_for_linux(
                    &profile,
                    &paths,
                    keep_latest_n,
                ));
            }
            let mut items = Vec::new();
            let mut total_files = 0u64;

            for cand in candidates {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if is_excluded(&cand.path, &excludes) {
                    continue;
                }

                let (size_bytes, file_count) = if cand.id_suffix == "journalctl" {
                    estimate_journal_reclaim(
                        &cand.path,
                        Some(Duration::from_secs(7 * 86_400)),
                        None,
                        &cancel_bg,
                    )?
                } else if cand.id_suffix == "journalctl_size" {
                    estimate_journal_reclaim(&cand.path, None, Some(500 * 1024 * 1024), &cancel_bg)?
                } else if cand.id_suffix == "paccache" {
                    estimate_pacman_cache_reclaim(&cand.path, None, 2, &cancel_bg)?
                } else if cand.id_suffix == "pacman" {
                    estimate_pacman_cache_reclaim(
                        &cand.path,
                        Some(Path::new("/var/lib/pacman/local")),
                        1,
                        &cancel_bg,
                    )?
                } else if matches!(cand.method, CleanMethod::CliCommand { .. })
                    && (cand.path == Path::new("/nix/store")
                        || cand.id_suffix.starts_with("nix_gen_")
                        || cand.id_suffix == "nix_nh_clean")
                {
                    let profile_filter = if cand.id_suffix.starts_with("nix_gen_") {
                        cand.path
                            .parent()
                            .zip(cand.path.file_name().and_then(|n| n.to_str()))
                    } else {
                        None
                    };
                    let (est_bytes, est_count) =
                        measure_nix_prunable_estimate(&nix_gens, profile_filter, &cancel_bg)?;
                    let fallback_count = if cand.path == Path::new("/nix/store") {
                        est_count.max(1)
                    } else {
                        est_count
                    };
                    (est_bytes, fallback_count)
                } else if cand.id_suffix == "coredump" {
                    measure_coredump_files(&cand.path, &cancel_bg)?
                } else if matches!(cand.id_suffix.as_str(), "flatpak" | "flatpak_user") {
                    measure_flatpak_unused_reclaim(&cand.path, &cancel_bg)?
                } else if is_real_dir(&cand.path.join("repo").join("objects")) {
                    // Avoid walking 100k+ OSTree objects in `repo/objects`; inspect summary/metadata only.
                    measure_ostree_or_flatpak_summary(&cand.path, &cancel_bg)?
                } else if matches!(cand.method, CleanMethod::FileDelete) {
                    let Some(measured) =
                        measure_dir_if_safe_for_clean(&cand.path, &protected_ctx, &cancel_bg)?
                    else {
                        continue;
                    };
                    measured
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
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: cand.notes,
                });
            }

            let total_bytes = compute_linux_non_overlapping_bytes(&items);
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

    if entry_count == 0 && is_real_dir(&repo_dir.join("objects")) {
        entry_count = 1;
    }

    Ok((summary_bytes, entry_count))
}

fn allocated_file_bytes(meta: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let blocks = meta.blocks().saturating_mul(512);
        if blocks > 0 || meta.len() == 0 {
            blocks
        } else {
            meta.len()
        }
    }
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

/// Computes non-overlapping reclaimable bytes across `system.linux` items so mutually overlapping
/// targets (`journalctl` vs `journalctl_size`, `paccache` vs `pacman`, `nix` vs `nix_nh_clean` /
/// `nix_gen_*`) are never double-counted in summary totals.
pub fn compute_linux_non_overlapping_bytes(items: &[CleanItem]) -> u64 {
    let mut journal_max = 0u64;
    let mut pacman_max = 0u64;
    let mut nix_full_max = 0u64;
    let mut nix_gen_sum = 0u64;
    let mut other_sum = 0u64;

    for item in items {
        if item.id == "system.linux:journalctl" || item.id == "system.linux:journalctl_size" {
            journal_max = journal_max.max(item.size_bytes);
        } else if item.id == "system.linux:paccache" || item.id == "system.linux:pacman" {
            pacman_max = pacman_max.max(item.size_bytes);
        } else if item.id == "system.linux:nix" || item.id == "system.linux:nix_nh_clean" {
            nix_full_max = nix_full_max.max(item.size_bytes);
        } else if item.id.starts_with("system.linux:nix_gen_") {
            nix_gen_sum = nix_gen_sum.saturating_add(item.size_bytes);
        } else {
            other_sum = other_sum.saturating_add(item.size_bytes);
        }
    }

    other_sum
        .saturating_add(journal_max)
        .saturating_add(pacman_max)
        .saturating_add(nix_full_max.max(nix_gen_sum))
}

/// Estimates reclaimable `(bytes, file_count)` for systemd journal vacuuming (`--vacuum-time` or
/// `--vacuum-size`) without double-counting the full `/var/log/journal` directory across both items.
pub fn estimate_journal_reclaim(
    journal_dir: &Path,
    older_than: Option<Duration>,
    cap_bytes: Option<u64>,
    cancel: &CancellationToken,
) -> Result<(u64, u64), CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    if !is_real_dir(journal_dir) {
        return Ok((0, 0));
    }
    let now = SystemTime::now();
    run_walk_with_serial_fallback(journal_dir, |walker| {
        let mut total_bytes = 0u64;
        let mut file_count = 0u64;
        for entry_res in walker {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let ft = entry.file_type();
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if let Some(min_age) = older_than {
                let is_old = meta
                    .modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .is_some_and(|age| age >= min_age);
                if !is_old {
                    continue;
                }
            }
            total_bytes = total_bytes.saturating_add(allocated_file_bytes(&meta));
            file_count = file_count.saturating_add(1);
        }

        if let Some(cap) = cap_bytes {
            let reclaim = total_bytes.saturating_sub(cap);
            if reclaim == 0 {
                return Ok((0, 0));
            }
            return Ok((reclaim, file_count.max(1)));
        }

        Ok((total_bytes, file_count))
    })
}

fn parse_pacman_pkg_filename(name: &str) -> Option<(String, String)> {
    let base = name.strip_suffix(".sig").unwrap_or(name);
    let pkg_idx = base.find(".pkg.tar")?;
    let stem = &base[..pkg_idx];
    // <pkgname>-<pkgver>-<pkgrel>-<arch>
    let mut parts = stem.rsplitn(4, '-');
    let _arch = parts.next()?;
    let pkgrel = parts.next()?;
    let pkgver = parts.next()?;
    let pkgname = parts.next()?;
    if pkgname.is_empty() || pkgver.is_empty() || pkgrel.is_empty() {
        return None;
    }
    let pkg_ver_rel = format!("{pkgname}-{pkgver}-{pkgrel}");
    Some((pkgname.to_string(), pkg_ver_rel))
}

/// Estimates reclaimable `(bytes, file_count)` for `paccache -r -k <keep_versions>` or
/// `pacman -Sc` (when `local_db_dir` is `Some` and readable).
pub fn estimate_pacman_cache_reclaim(
    pkg_dir: &Path,
    local_db_dir: Option<&Path>,
    keep_versions: usize,
    cancel: &CancellationToken,
) -> Result<(u64, u64), CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    if !is_real_dir(pkg_dir) {
        return Ok((0, 0));
    }
    let Ok(entries) = std::fs::read_dir(pkg_dir) else {
        return Ok((0, 0));
    };

    let installed_set: Option<HashSet<String>> = local_db_dir.and_then(|db| {
        if !is_real_dir(db) {
            return None;
        }
        let rd = std::fs::read_dir(db).ok()?;
        let mut set = HashSet::new();
        for e in rd.flatten() {
            if let Some(name) = e.file_name().to_str() {
                set.insert(name.to_string());
            }
        }
        Some(set)
    });

    struct PkgFile {
        pkgname: String,
        pkg_ver_rel: String,
        bytes: u64,
        mtime: SystemTime,
        filename: String,
    }

    let mut by_ver: BTreeMap<String, PkgFile> = BTreeMap::new();
    let mut sig_bytes: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    for entry in entries.flatten() {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        let bytes = allocated_file_bytes(&meta);

        if let Some(pkg_fname) = fname.strip_suffix(".sig") {
            let slot = sig_bytes.entry(pkg_fname.to_string()).or_insert((0, 0));
            slot.0 = slot.0.saturating_add(bytes);
            slot.1 = slot.1.saturating_add(1);
            continue;
        }

        let Some((pkgname, pkg_ver_rel)) = parse_pacman_pkg_filename(&fname) else {
            continue;
        };
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        by_ver.insert(
            fname.clone(),
            PkgFile {
                pkgname,
                pkg_ver_rel,
                bytes,
                mtime,
                filename: fname,
            },
        );
    }

    let mut reclaim_bytes = 0u64;
    let mut reclaim_files = 0u64;

    if let Some(installed) = installed_set {
        for (fname, pkg) in by_ver {
            if !installed.contains(&pkg.pkg_ver_rel) {
                reclaim_bytes = reclaim_bytes.saturating_add(pkg.bytes);
                reclaim_files = reclaim_files.saturating_add(1);
                if let Some((sb, sc)) = sig_bytes.get(&fname) {
                    reclaim_bytes = reclaim_bytes.saturating_add(*sb);
                    reclaim_files = reclaim_files.saturating_add(*sc);
                }
            }
        }
        return Ok((reclaim_bytes, reclaim_files));
    }

    let mut grouped: BTreeMap<String, Vec<PkgFile>> = BTreeMap::new();
    for pkg in by_ver.into_values() {
        grouped.entry(pkg.pkgname.clone()).or_default().push(pkg);
    }
    for (_name, mut vers) in grouped {
        vers.sort_by(|a, b| {
            b.mtime
                .cmp(&a.mtime)
                .then_with(|| b.filename.cmp(&a.filename))
        });
        for old in vers.into_iter().skip(keep_versions) {
            reclaim_bytes = reclaim_bytes.saturating_add(old.bytes);
            reclaim_files = reclaim_files.saturating_add(1);
            if let Some((sb, sc)) = sig_bytes.get(&old.filename) {
                reclaim_bytes = reclaim_bytes.saturating_add(*sb);
                reclaim_files = reclaim_files.saturating_add(*sc);
            }
        }
    }

    Ok((reclaim_bytes, reclaim_files))
}

fn measure_nix_prunable_estimate(
    gens: &[NixGenerationEntry],
    profile_filter: Option<(&Path, &str)>,
    cancel: &CancellationToken,
) -> Result<(u64, u64), CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let kept_targets: HashSet<&Path> = gens
        .iter()
        .filter(|g| !g.prunable)
        .filter_map(|g| g.store_target.as_deref())
        .collect();

    let mut seen_targets: HashSet<&Path> = HashSet::new();
    let mut prunable_count = 0u64;
    let mut total_bytes = 0u64;

    for g in gens.iter().filter(|g| g.prunable) {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if let Some((dir, name)) = profile_filter
            && (g.profile_dir != dir || g.profile_name != name)
        {
            continue;
        }
        prunable_count = prunable_count.saturating_add(1);
        let Some(target) = g.store_target.as_deref() else {
            continue;
        };
        if kept_targets.contains(target) || !seen_targets.insert(target) {
            continue;
        }
        let (dir_bytes, _) = measure_path_dedup_inodes(target, cancel)?;
        if dir_bytes > 0 {
            total_bytes = total_bytes.saturating_add(dir_bytes);
        } else if target.starts_with("/nix/store")
            && is_program_in_path("nix-store")
            && let Some(target_str) = target.to_str()
            && let Ok(out) = run_command_bounded(
                "nix-store",
                &["--query", "--size", target_str],
                &[],
                Duration::from_millis(500),
                64 * 1024,
            )
            && out.status.success()
            && let Ok(sz) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>()
        {
            total_bytes = total_bytes.saturating_add(sz);
        }
    }

    Ok((total_bytes, prunable_count))
}

fn parse_flatpak_metadata_refs(content: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        for prefix in ["runtime=", "sdk=", "BaseApp="] {
            if let Some(val) = trimmed.strip_prefix(prefix) {
                let r = val.trim();
                if !r.is_empty() {
                    refs.push(r.to_string());
                }
            }
        }
    }
    refs
}

fn flatpak_runtime_files_dir(branch_dir: &Path) -> Option<PathBuf> {
    let active_link = branch_dir.join("active");
    if let Ok(target) = std::fs::read_link(&active_link) {
        let candidate = if target.is_relative() {
            branch_dir.join(&target).join("files")
        } else {
            target.join("files")
        };
        if is_real_dir(&candidate) {
            return Some(candidate);
        }
    }
    let Ok(entries) = std::fs::read_dir(branch_dir) else {
        return None;
    };
    for entry in entries.flatten() {
        let p = entry.path().join("files");
        if is_real_dir(&p) {
            return Some(p);
        }
    }
    None
}

/// Estimates reclaimable `(bytes, count)` for unused Flatpak runtimes under `root` without
/// walking `repo/objects`, falling back to [`measure_ostree_or_flatpak_summary`] for non-Flatpak
/// OSTree roots.
pub fn measure_flatpak_unused_reclaim(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<(u64, u64), CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    if !is_real_dir(root) {
        return Ok((0, 0));
    }

    let runtime_root = root.join("runtime");
    if !is_real_dir(&runtime_root) {
        return measure_ostree_or_flatpak_summary(root, cancel);
    }

    let mut referenced_refs: HashSet<String> = HashSet::new();
    let app_root = root.join("app");
    if is_real_dir(&app_root)
        && let Ok(apps) = std::fs::read_dir(&app_root)
    {
        for app_entry in apps.flatten() {
            let Ok(arches) = std::fs::read_dir(app_entry.path()) else {
                continue;
            };
            for arch_entry in arches.flatten() {
                let Ok(branches) = std::fs::read_dir(arch_entry.path()) else {
                    continue;
                };
                for branch_entry in branches.flatten() {
                    let bpath = branch_entry.path();
                    let meta_path = ["active/metadata", "current/metadata"]
                        .into_iter()
                        .map(|rel| bpath.join(rel))
                        .find(|p| p.is_file());
                    if let Some(mp) = meta_path
                        && let Ok(raw) = std::fs::read_to_string(&mp)
                    {
                        referenced_refs.extend(parse_flatpak_metadata_refs(&raw));
                    }
                }
            }
        }
    }

    let mut unused_bytes = 0u64;
    let mut unused_count = 0u64;
    if let Ok(runtimes) = std::fs::read_dir(&runtime_root) {
        for rt_entry in runtimes.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let rt_id = rt_entry.file_name().to_string_lossy().into_owned();
            let Ok(arches) = std::fs::read_dir(rt_entry.path()) else {
                continue;
            };
            for arch_entry in arches.flatten() {
                let arch = arch_entry.file_name().to_string_lossy().into_owned();
                let Ok(branches) = std::fs::read_dir(arch_entry.path()) else {
                    continue;
                };
                for branch_entry in branches.flatten() {
                    let branch = branch_entry.file_name().to_string_lossy().into_owned();
                    let full_ref = format!("{rt_id}/{arch}/{branch}");
                    let is_direct_or_ext = referenced_refs.contains(&full_ref)
                        || referenced_refs.iter().any(|used| {
                            let Some((used_id, used_rest)) = used.split_once('/') else {
                                return false;
                            };
                            used_rest == format!("{arch}/{branch}")
                                && rt_id.starts_with(used_id)
                                && rt_id.as_bytes().get(used_id.len()) == Some(&b'.')
                        });
                    if is_direct_or_ext {
                        continue;
                    }
                    if let Some(files_dir) = flatpak_runtime_files_dir(&branch_entry.path()) {
                        let (bytes, _) = measure_path_dedup_inodes(&files_dir, cancel)?;
                        unused_bytes = unused_bytes.saturating_add(bytes);
                        unused_count = unused_count.saturating_add(1);
                    }
                }
            }
        }
    }

    // Add staging tmp bytes from repo/tmp without walking repo/objects.
    let tmp_dir = root.join("repo").join("tmp");
    if is_real_dir(&tmp_dir)
        && let Ok(entries) = std::fs::read_dir(&tmp_dir)
    {
        for entry in entries.flatten().take(256) {
            if let Ok(m) = std::fs::symlink_metadata(entry.path())
                && !m.file_type().is_symlink()
                && m.is_file()
            {
                unused_bytes = unused_bytes.saturating_add(allocated_file_bytes(&m));
                unused_count = unused_count.saturating_add(1);
            }
        }
    }

    Ok((unused_bytes, unused_count))
}

/// Minimum age required for `/var/tmp` entries per the Linux Filesystem Hierarchy Standard (7 days).
pub const LINUX_VAR_TMP_MIN_AGE: Duration = VAR_TMP_MIN_ENTRY_AGE;

const MAX_TEMP_INSPECT_DEPTH: usize = 16;
const MAX_TEMP_INSPECT_ENTRIES: usize = 16_384;

/// Classification of a Linux temporary root directory governing age and risk policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxTempRootKind {
    /// Shared `/tmp` root (24h minimum age, strict UID ownership, Tier 1/Tier 2 split).
    SystemTmp,
    /// Shared `/var/tmp` root (FHS 7-day minimum age, strict UID ownership, Tier 1/Tier 2 split).
    VarTmp,
    /// Private user `$TMPDIR` outside `/tmp` and `/var/tmp` (24h minimum age).
    UserTempDir,
}

/// Root directory and policy kind inspected by the Linux `/tmp` & `/var/tmp` cleaner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxTempRootSpec {
    pub path: PathBuf,
    pub kind: LinuxTempRootKind,
}

/// Pure candidate descriptor emitted by Linux temporary directory discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxTempCandidate {
    pub label: String,
    pub path: PathBuf,
    pub allowed_root: PathBuf,
    pub risk: RiskLevel,
    pub notes: String,
}

/// Layer 2: Returns `true` if a top-level entry name in `/tmp`, `/var/tmp`, or Linux `$TMPDIR`
/// matches a protected dotfile, IPC socket/runtime directory, desktop session state, or lock/PID file.
#[must_use]
pub fn is_protected_linux_tmp_entry_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if lower == "snap-private-tmp"
        || lower.starts_with("snap-private-tmp-")
        || lower == "temporaryitems"
    {
        return true;
    }

    const PROTECTED_PREFIXES: &[&str] = &[
        "systemd-private-",
        "ssh-",
        "wayland-",
        "dbus-",
        "orbit-",
        "pulse-",
        "pipewire-",
        "tmux-",
        "screen-",
        "gpg-",
        "nvim",
        "vim",
        "emacs",
        "vscode-",
        "code-",
        "sddm-",
        "gdm-",
        "xauth",
        "hypr",
        "sway",
        "kde-",
        "plasma-",
        "kio",
        "keyring-",
        "runtime-",
        "agentkit-",
        "com.apple.",
        "lock.",
    ];
    if PROTECTED_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }

    const PROTECTED_SUFFIXES: &[&str] = &[".sock", ".socket", ".pid", ".lock"];
    PROTECTED_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

/// Layer 5 (Tier 1): Returns `true` if `name` matches a well-known temporary/cache artifact pattern
/// eligible for `RiskLevel::Safe` (`selected_by_default: true`) once all safety layers pass.
#[must_use]
pub fn is_known_safe_linux_tmp_artifact(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "node-compile-cache" || lower.starts_with("node-compile-cache-") {
        return true;
    }

    const SAFE_PREFIXES: &[&str] = &[
        "broomie-",
        "tmp.",
        "tmp_",
        "v8-compile-cache-",
        "ts-node-",
        "tsx-",
        "npm-",
        "yarn-",
        "pnpm-",
        "bun-",
        "pip-",
        "uv-",
        "pytest-",
        "pyright-",
        "mypy-",
        "cargo-",
        "rustc-",
        "rust-",
        "go-build",
        "makepkg",
        "yay-",
        "paru-",
        "cmake-",
        "ccache-",
        "playwright",
        "puppeteer",
        "chromium",
        "chrome-",
        "firefox",
        "mozilla-",
        "electron",
        "hsperfdata_",
        "jffi",
        "jna-",
        "gradle-",
        "kotlin-",
        "android-",
        "mesa_shader_cache",
        "flatpak-cache-",
        "appimage-",
        "config-processed-",
        "cursor-agent-logs-",
        "devin-overflows-",
    ];
    if SAFE_PREFIXES.iter().any(|prefix| lower.starts_with(prefix)) {
        return true;
    }

    const SAFE_SUFFIXES: &[&str] = &[".tmp", ".temp", ".bak", ".part", ".crdownload"];
    SAFE_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

/// Parses a single `/proc/<pid>/maps` line and returns the mapped absolute pathname if present
/// (stripping any trailing `" (deleted)"` suffix and ignoring anonymous/pseudo mappings).
pub fn parse_proc_maps_path_bytes(line: &[u8]) -> Option<&[u8]> {
    let mut rest = trim_ascii_start_bytes(line);
    for _ in 0..5 {
        let ws = rest.iter().position(|b| b.is_ascii_whitespace())?;
        rest = trim_ascii_start_bytes(&rest[ws..]);
    }
    rest = trim_ascii_end_bytes(rest);
    if rest.is_empty() || rest[0] != b'/' {
        return None;
    }
    Some(rest.strip_suffix(b" (deleted)").unwrap_or(rest))
}

fn trim_ascii_start_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, tail)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = tail;
        } else {
            break;
        }
    }
    bytes
}

fn trim_ascii_end_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((last, head)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = head;
        } else {
            break;
        }
    }
    bytes
}

/// Builds the default Linux temporary roots from `paths`, deduplicated by canonical path.
///
/// Always includes `paths.temp_dir`; when `paths.is_real_home()` is true, also includes
/// `/tmp` and `/var/tmp` so `TMPDIR` overrides never cause `/tmp` or `/var/tmp` to be missed.
#[must_use]
pub fn default_linux_temp_roots(paths: &StandardPaths) -> Vec<LinuxTempRootSpec> {
    let mut specs = Vec::new();
    let user_kind = classify_linux_temp_root(&paths.temp_dir);
    specs.push(LinuxTempRootSpec {
        path: paths.temp_dir.clone(),
        kind: user_kind,
    });

    if paths.is_real_home() {
        specs.push(LinuxTempRootSpec {
            path: PathBuf::from("/tmp"),
            kind: LinuxTempRootKind::SystemTmp,
        });
        specs.push(LinuxTempRootSpec {
            path: PathBuf::from("/var/tmp"),
            kind: LinuxTempRootKind::VarTmp,
        });
    }

    dedup_temp_root_specs(specs)
}

fn classify_linux_temp_root(path: &Path) -> LinuxTempRootKind {
    if is_var_tmp_root(path) {
        return LinuxTempRootKind::VarTmp;
    }
    if is_system_tmp_root(path) {
        return LinuxTempRootKind::SystemTmp;
    }
    LinuxTempRootKind::UserTempDir
}

fn is_var_tmp_root(path: &Path) -> bool {
    const VAR_TMP_ROOTS: [&str; 2] = ["/var/tmp", "/private/var/tmp"];
    if VAR_TMP_ROOTS.iter().any(|r| path == Path::new(r)) {
        return true;
    }
    std::fs::canonicalize(path)
        .ok()
        .is_some_and(|c| VAR_TMP_ROOTS.iter().any(|r| c == Path::new(r)))
}

fn is_system_tmp_root(path: &Path) -> bool {
    const SYS_TMP_ROOTS: [&str; 2] = ["/tmp", "/private/tmp"];
    if SYS_TMP_ROOTS.iter().any(|r| path == Path::new(r)) {
        return true;
    }
    std::fs::canonicalize(path)
        .ok()
        .is_some_and(|c| SYS_TMP_ROOTS.iter().any(|r| c == Path::new(r)))
}

fn dedup_temp_root_specs(specs: Vec<LinuxTempRootSpec>) -> Vec<LinuxTempRootSpec> {
    let mut out: Vec<LinuxTempRootSpec> = Vec::new();
    let mut seen_canon: HashSet<PathBuf> = HashSet::new();
    for spec in specs {
        let canon = std::fs::canonicalize(&spec.path)
            .unwrap_or_else(|_| normalize_lexical_path(&spec.path));
        if seen_canon.insert(canon) {
            out.push(spec);
        }
    }
    out
}

/// Performs ONE pure-Rust pass over Linux `/proc/<pid>/{fd,cwd,maps}` to collect open or
/// memory-mapped paths falling under `roots` (plus `/tmp` and `/var/tmp`).
///
/// Unreadable PIDs/entries (`EACCES`, `ENOENT`) are skipped cleanly without spawning `lsof`.
#[must_use]
pub fn collect_linux_proc_open_paths(roots: &[PathBuf]) -> HashSet<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        collect_linux_proc_open_paths_inner(roots, &CancellationToken::new()).unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = roots;
        HashSet::new()
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_proc_open_paths_inner(
    roots: &[PathBuf],
    cancel: &CancellationToken,
) -> Result<HashSet<PathBuf>, CleanerError> {
    use std::ffi::OsStr;
    use std::io::{BufRead, BufReader};
    use std::os::unix::ffi::OsStrExt;

    let mut tracked_roots: Vec<PathBuf> = Vec::new();
    for raw in roots
        .iter()
        .map(PathBuf::as_path)
        .chain([Path::new("/tmp"), Path::new("/var/tmp")])
    {
        let norm = normalize_lexical_path(raw);
        if !tracked_roots.contains(&norm) {
            tracked_roots.push(norm);
        }
        if let Ok(canon) = std::fs::canonicalize(raw)
            && !tracked_roots.contains(&canon)
        {
            tracked_roots.push(canon);
        }
    }

    let mut open_paths = HashSet::new();
    let Ok(proc_entries) = std::fs::read_dir("/proc") else {
        return Ok(open_paths);
    };

    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    for pid_entry in proc_entries.flatten() {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let pid_name = pid_entry.file_name();
        let Some(pid_str) = pid_name.to_str() else {
            continue;
        };
        if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid_dir = pid_entry.path();

        if let Ok(cwd) = std::fs::read_link(pid_dir.join("cwd")) {
            record_proc_path_if_tracked(&cwd, &tracked_roots, &mut open_paths);
        }

        if let Ok(fd_entries) = std::fs::read_dir(pid_dir.join("fd")) {
            for fd_entry in fd_entries.flatten() {
                if let Ok(target) = std::fs::read_link(fd_entry.path()) {
                    record_proc_path_if_tracked(&target, &tracked_roots, &mut open_paths);
                }
            }
        }

        if let Ok(maps_file) = std::fs::File::open(pid_dir.join("maps")) {
            let mut reader = BufReader::new(maps_file);
            loop {
                line_buf.clear();
                match reader.read_until(b'\n', &mut line_buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Some(raw_bytes) = parse_proc_maps_path_bytes(&line_buf) {
                            let path = Path::new(OsStr::from_bytes(raw_bytes));
                            record_proc_path_if_tracked(path, &tracked_roots, &mut open_paths);
                        }
                    }
                }
            }
        }
    }

    Ok(open_paths)
}

#[cfg(target_os = "linux")]
fn record_proc_path_if_tracked(
    raw_path: &Path,
    tracked_roots: &[PathBuf],
    out: &mut HashSet<PathBuf>,
) {
    let stripped = strip_proc_deleted_suffix(raw_path);
    if !stripped.is_absolute() {
        return;
    }
    let norm = normalize_lexical_path(&stripped);
    if tracked_roots.iter().any(|root| norm.starts_with(root)) {
        out.insert(norm);
    }
}

fn strip_proc_deleted_suffix(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        if let Some(trimmed) = bytes.strip_suffix(b" (deleted)") {
            return PathBuf::from(OsStr::from_bytes(trimmed));
        }
        path.to_path_buf()
    }
    #[cfg(not(unix))]
    {
        let s = path.to_string_lossy();
        if let Some(trimmed) = s.strip_suffix(" (deleted)") {
            PathBuf::from(trimmed)
        } else {
            path.to_path_buf()
        }
    }
}

struct ActiveOpenIndex {
    active_paths: HashSet<PathBuf>,
}

impl ActiveOpenIndex {
    fn from_paths(open_paths: &HashSet<PathBuf>) -> Self {
        let mut active_paths = HashSet::new();
        for raw in open_paths {
            let stripped = strip_proc_deleted_suffix(raw);
            let norm = normalize_lexical_path(&stripped);
            insert_ancestors(&norm, &mut active_paths);
            let canon = canonicalize_with_existing_prefix(&norm);
            if canon != norm {
                insert_ancestors(&canon, &mut active_paths);
            }
        }
        Self { active_paths }
    }

    fn is_open(&self, path: &Path) -> bool {
        if self.active_paths.is_empty() {
            return false;
        }
        let norm = normalize_lexical_path(path);
        if self.active_paths.contains(&norm) {
            return true;
        }
        let canon = canonicalize_with_existing_prefix(&norm);
        canon != norm && self.active_paths.contains(&canon)
    }
}

fn insert_ancestors(path: &Path, set: &mut HashSet<PathBuf>) {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() || ancestor.parent().is_none() {
            break;
        }
        set.insert(ancestor.to_path_buf());
    }
}

/// Collects safe Linux `/tmp`, `/var/tmp`, and `$TMPDIR` candidates for [`StandardPaths`].
#[must_use]
pub fn collect_linux_tmp_candidates(paths: &StandardPaths) -> Vec<LinuxTempCandidate> {
    let roots = default_linux_temp_roots(paths);
    collect_linux_tmp_candidates_with_roots(paths, &roots, None)
}

/// Collects safe Linux temporary directory candidates across explicit `roots` and an optional
/// injected set of open/mapped paths (enabling deterministic cross-platform `/proc` simulation).
#[must_use]
pub fn collect_linux_tmp_candidates_with_roots(
    paths: &StandardPaths,
    roots: &[LinuxTempRootSpec],
    open_paths_override: Option<&HashSet<PathBuf>>,
) -> Vec<LinuxTempCandidate> {
    collect_linux_tmp_candidates_with_roots_and_cancel(
        paths,
        roots,
        open_paths_override,
        &CancellationToken::new(),
    )
    .unwrap_or_default()
}

/// Cancellation-aware implementation of [`collect_linux_tmp_candidates_with_roots`].
pub(crate) fn collect_linux_tmp_candidates_with_roots_and_cancel(
    paths: &StandardPaths,
    roots: &[LinuxTempRootSpec],
    open_paths_override: Option<&HashSet<PathBuf>>,
    cancel: &CancellationToken,
) -> Result<Vec<LinuxTempCandidate>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let dedup_roots = dedup_temp_root_specs(roots.to_vec());
    if dedup_roots.is_empty() {
        return Ok(Vec::new());
    }

    let owned_open_paths;
    let open_paths_ref = if let Some(injected) = open_paths_override {
        injected
    } else {
        #[cfg(target_os = "linux")]
        {
            let root_paths: Vec<PathBuf> = dedup_roots.iter().map(|r| r.path.clone()).collect();
            owned_open_paths = collect_linux_proc_open_paths_inner(&root_paths, cancel)?;
            &owned_open_paths
        }
        #[cfg(not(target_os = "linux"))]
        {
            owned_open_paths = HashSet::new();
            &owned_open_paths
        }
    };
    let active_open = ActiveOpenIndex::from_paths(open_paths_ref);

    #[cfg(unix)]
    let current_uid = current_unix_uid();

    let self_protected_paths = collect_self_protected_paths(paths);
    let now = SystemTime::now();
    let mut candidates = Vec::new();
    let mut seen_entries: HashSet<PathBuf> = HashSet::new();

    for root in &dedup_roots {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(&root.path) {
            continue;
        }
        let Ok(root_meta) = std::fs::symlink_metadata(&root.path) else {
            continue;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            continue;
        }

        #[cfg(unix)]
        let uid_filter = if matches!(
            root.kind,
            LinuxTempRootKind::SystemTmp | LinuxTempRootKind::VarTmp
        ) {
            let Some(uid) = current_uid else {
                // Fail closed on shared /tmp or /var/tmp if current UID cannot be resolved.
                continue;
            };
            Some(uid)
        } else {
            None
        };
        #[cfg(unix)]
        let root_dev = {
            use std::os::unix::fs::MetadataExt;
            root_meta.dev()
        };

        let min_age = match root.kind {
            LinuxTempRootKind::VarTmp => LINUX_VAR_TMP_MIN_AGE,
            LinuxTempRootKind::SystemTmp | LinuxTempRootKind::UserTempDir => MIN_TEMP_ENTRY_AGE,
        };

        let Ok(entries) = std::fs::read_dir(&root.path) else {
            continue;
        };

        let root_canon = canonicalize_with_existing_prefix(&root.path);
        let mut root_candidates = Vec::new();

        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            if is_protected_linux_tmp_entry_name(&name) {
                continue;
            }

            let entry_path = entry.path();
            if is_protected_cleaner_target(&entry_path)
                || conflicts_with_self_paths(&entry_path, &root_canon, &self_protected_paths)
                || active_open.is_open(&entry_path)
            {
                continue;
            }

            let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if !is_top_level_entry_type_safe(
                &meta,
                #[cfg(unix)]
                root_dev,
                #[cfg(unix)]
                uid_filter,
            ) {
                continue;
            }

            if !inspect_entry_safe_and_aged(
                &root.path,
                &entry_path,
                &meta,
                min_age,
                now,
                &active_open,
                &self_protected_paths,
                #[cfg(unix)]
                root_dev,
                #[cfg(unix)]
                uid_filter,
                cancel,
            )? {
                continue;
            }

            let canon_entry = canonicalize_with_existing_prefix(&entry_path);
            if !seen_entries.insert(canon_entry) {
                continue;
            }

            let (label, risk, notes) = classify_linux_temp_candidate(root.kind, &name);
            root_candidates.push(LinuxTempCandidate {
                label,
                path: entry_path,
                allowed_root: root.path.clone(),
                risk,
                notes,
            });
        }

        root_candidates.sort_by(|a, b| a.path.cmp(&b.path));
        candidates.extend(root_candidates);
    }

    Ok(candidates)
}

fn is_top_level_entry_type_safe(
    meta: &std::fs::Metadata,
    #[cfg(unix)] root_dev: u64,
    #[cfg(unix)] uid_filter: Option<u32>,
) -> bool {
    let ft = meta.file_type();
    let basic_ok = !ft.is_symlink() && (ft.is_file() || ft.is_dir());
    #[cfg(not(unix))]
    {
        basic_ok
    }
    #[cfg(unix)]
    {
        if !basic_ok {
            return false;
        }
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if ft.is_socket() || ft.is_fifo() || ft.is_block_device() || ft.is_char_device() {
            return false;
        }
        if meta.dev() != root_dev {
            return false;
        }
        if let Some(uid) = uid_filter
            && meta.uid() != uid
        {
            return false;
        }
        true
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_entry_safe_and_aged(
    root_path: &Path,
    entry_path: &Path,
    meta: &std::fs::Metadata,
    min_age: Duration,
    now: SystemTime,
    active_open: &ActiveOpenIndex,
    self_protected_paths: &[PathBuf],
    #[cfg(unix)] root_dev: u64,
    #[cfg(unix)] uid_filter: Option<u32>,
    cancel: &CancellationToken,
) -> Result<bool, CleanerError> {
    if !is_metadata_aged_at_least(meta, min_age, now) {
        return Ok(false);
    }
    if !meta.is_dir() {
        return Ok(true);
    }

    let mut stack = vec![(entry_path.to_path_buf(), 0usize)];
    let mut visited = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            return Ok(false);
        };
        for child_res in read_dir {
            let Ok(child) = child_res else {
                return Ok(false);
            };
            visited += 1;
            if visited > MAX_TEMP_INSPECT_ENTRIES {
                return Ok(false);
            }

            let child_path = child.path();
            let Ok(cmeta) = std::fs::symlink_metadata(&child_path) else {
                return Ok(false);
            };
            let cft = cmeta.file_type();

            #[cfg(unix)]
            {
                use std::os::unix::fs::{FileTypeExt, MetadataExt};
                if cft.is_socket() || cft.is_fifo() || cft.is_block_device() || cft.is_char_device()
                {
                    return Ok(false);
                }
                if !cft.is_symlink() && !cft.is_file() && !cft.is_dir() {
                    return Ok(false);
                }
                if cmeta.dev() != root_dev {
                    return Ok(false);
                }
                if let Some(uid) = uid_filter
                    && cmeta.uid() != uid
                {
                    return Ok(false);
                }
            }
            #[cfg(not(unix))]
            {
                if !cft.is_symlink() && !cft.is_file() && !cft.is_dir() {
                    return Ok(false);
                }
            }

            let cname = child.file_name();
            let cname_str = cname.to_string_lossy();
            if is_protected_descendant_component(&cname_str, &child_path, root_path)
                || is_protected_cleaner_target(&child_path)
                || active_open.is_open(&child_path)
            {
                return Ok(false);
            }

            if !is_metadata_aged_at_least(&cmeta, min_age, now) {
                return Ok(false);
            }

            if cft.is_symlink() {
                if symlink_points_to_protected_target(&child_path, self_protected_paths) {
                    return Ok(false);
                }
                continue;
            }

            if cft.is_dir() {
                if depth + 1 >= MAX_TEMP_INSPECT_DEPTH {
                    return Ok(false);
                }
                stack.push((child_path, depth + 1));
            }
        }
    }

    Ok(true)
}

fn is_metadata_aged_at_least(meta: &std::fs::Metadata, min_age: Duration, now: SystemTime) -> bool {
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    let Ok(age) = now.duration_since(mtime) else {
        return false;
    };
    age >= min_age
}

fn is_protected_descendant_component(name: &str, full_path: &Path, root_path: &Path) -> bool {
    let trimmed = if cfg!(windows) {
        name.trim_end_matches(['.', ' '])
    } else {
        name
    };
    if is_protected_credential_or_env_component_name(trimmed) {
        return true;
    }
    let scoped_path = full_path.strip_prefix(root_path).unwrap_or(full_path);
    trimmed.eq_ignore_ascii_case(".git") && !is_ephemeral_cache_git_path(scoped_path)
}

fn symlink_points_to_protected_target(
    symlink_path: &Path,
    self_protected_paths: &[PathBuf],
) -> bool {
    const PROTECTED_OS_ROOTS: &[&str] = &[
        "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys",
        "/System",
    ];
    let Ok(resolved) = std::fs::canonicalize(symlink_path) else {
        return std::fs::read_link(symlink_path).ok().is_some_and(|raw| {
            raw == Path::new("/") || PROTECTED_OS_ROOTS.iter().any(|p| raw.starts_with(p))
        });
    };
    resolved == Path::new("/")
        || PROTECTED_OS_ROOTS.iter().any(|p| resolved.starts_with(p))
        || self_protected_paths.iter().any(|p| resolved.starts_with(p))
}

fn classify_linux_temp_candidate(
    kind: LinuxTempRootKind,
    name: &str,
) -> (String, RiskLevel, String) {
    match kind {
        LinuxTempRootKind::SystemTmp => {
            if is_known_safe_linux_tmp_artifact(name) {
                (
                    format!("Linux /tmp Temporary Files — {name}"),
                    RiskLevel::Safe,
                    "User-owned temporary cache/artifact in /tmp (aged >=24h, verified not open in /proc)".to_string(),
                )
            } else {
                (
                    format!("Linux /tmp Stale Entry — {name}"),
                    RiskLevel::Moderate,
                    "User-owned stale entry in /tmp (aged >=24h, verified not open in /proc, non-IPC/runtime); review before selecting".to_string(),
                )
            }
        }
        LinuxTempRootKind::VarTmp => {
            if is_known_safe_linux_tmp_artifact(name) {
                (
                    format!("Linux /var/tmp Temporary Files — {name}"),
                    RiskLevel::Safe,
                    "User-owned temporary cache/artifact in /var/tmp (FHS aged >=7d, verified not open in /proc)".to_string(),
                )
            } else {
                (
                    format!("Linux /var/tmp Stale Entry — {name}"),
                    RiskLevel::Moderate,
                    "User-owned stale entry in /var/tmp (FHS aged >=7d, verified not open in /proc, non-IPC/runtime); review before selecting".to_string(),
                )
            }
        }
        LinuxTempRootKind::UserTempDir => (
            format!("User Temporary Files — {name}"),
            RiskLevel::Safe,
            "User-owned temporary entry in $TMPDIR (aged >=24h, verified not open in /proc)"
                .to_string(),
        ),
    }
}

fn collect_self_protected_paths(paths: &StandardPaths) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in [
        &paths.home,
        &paths.config_dir,
        &paths.data_dir,
        &paths.cache_dir,
        &paths.state_dir,
        &paths.temp_dir,
    ] {
        let norm = normalize_lexical_path(p);
        if !out.contains(&norm) {
            out.push(norm);
        }
        let canon = canonicalize_with_existing_prefix(p);
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    out
}

fn conflicts_with_self_paths(
    entry_path: &Path,
    current_root_canon: &Path,
    self_protected_paths: &[PathBuf],
) -> bool {
    let entry_canon = canonicalize_with_existing_prefix(entry_path);
    self_protected_paths
        .iter()
        .any(|sp| sp != current_root_canon && (entry_canon == *sp || sp.starts_with(&entry_canon)))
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

    #[test]
    fn parse_proc_maps_extracts_mapped_paths_and_deleted_suffix() {
        let line1 = b"7f1234000000-7f1234010000 r-xp 00000000 00:2b 12345  /tmp/node-compile-cache/mod.so\n";
        assert_eq!(
            parse_proc_maps_path_bytes(line1),
            Some(b"/tmp/node-compile-cache/mod.so".as_slice())
        );

        let line2 = b"7f1234000000-7f1234010000 r--p 00000000 00:2b 12346  /var/tmp/my dir/data.bin (deleted)\n";
        assert_eq!(
            parse_proc_maps_path_bytes(line2),
            Some(b"/var/tmp/my dir/data.bin".as_slice())
        );

        let anon = b"7f1234000000-7f1234010000 rw-p 00000000 00:00 0 \n";
        assert_eq!(parse_proc_maps_path_bytes(anon), None);

        let vdso =
            b"7ffe00000000-7ffe00002000 r-xp 00000000 00:00 0                          [vdso]\n";
        assert_eq!(parse_proc_maps_path_bytes(vdso), None);
    }

    #[test]
    fn linux_tmp_denylist_and_tier1_patterns_behave_as_expected() {
        for protected in [
            ".X11-unix",
            ".ICE-unix",
            ".XIM-unix",
            ".font-unix",
            ".orca-daemon-1000",
            "systemd-private-abc",
            "snap-private-tmp",
            "ssh-XXXXXX",
            "wayland-0",
            "dbus-123",
            "orbit-user",
            "pulse-abc",
            "pipewire-0",
            "tmux-1000",
            "screen-S-user",
            "gpg-abc",
            "nvim.user",
            "viminfo",
            "emacs1000",
            "vscode-ts",
            "code-ipc",
            "sddm-auth-1",
            "gdm-auth-1",
            "xauth-1000",
            "hyprland-1",
            "sway-ipc",
            "kde-user",
            "plasma-1",
            "kio_1",
            "keyring-1",
            "runtime-user",
            "agentkit-session-v2",
            "TemporaryItems",
            "com.apple.launchd",
            "app.sock",
            "daemon.socket",
            "service.pid",
            "uv-9af1.lock",
            "lock.1234",
        ] {
            assert!(
                is_protected_linux_tmp_entry_name(protected),
                "expected `{protected}` to be protected"
            );
        }

        for safe in [
            "broomie-123",
            "tmp.abcd",
            "tmp_work",
            "dump.tmp",
            "scratch.temp",
            "old.bak",
            "download.part",
            "video.crdownload",
            "node-compile-cache",
            "v8-compile-cache-1000",
            "ts-node-1",
            "tsx-1000",
            "npm-123",
            "yarn-123",
            "pnpm-123",
            "bun-123",
            "pip-build-1",
            "uv-cache-1",
            "pytest-of-user",
            "pyright-1",
            "mypy-1",
            "cargo-install1",
            "rustc-1",
            "rust-analyzer-1",
            "go-build3284055242",
            "makepkg-build",
            "yay-1000",
            "paru-1000",
            "cmake-build",
            "ccache-tmp",
            "playwright-artifacts",
            "puppeteer_dev",
            "chromium-prof",
            "chrome-123",
            "firefox-tmp",
            "mozilla-123",
            "electron-123",
            "hsperfdata_user",
            "jffi123.so",
            "jna-1000",
            "gradle-123",
            "kotlin-daemon",
            "android-ndk",
            "mesa_shader_cache_db",
            "flatpak-cache-1",
            "appimage-extract",
            "config-processed-123.yaml",
            "cursor-agent-logs-1000",
            "devin-overflows-1000",
        ] {
            assert!(
                !is_protected_linux_tmp_entry_name(safe),
                "`{safe}` must not be blocked by denylist"
            );
            assert!(
                is_known_safe_linux_tmp_artifact(safe),
                "expected `{safe}` to match Tier 1 Safe artifact"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_open_paths_detects_live_open_fd_in_temp_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let open_file = tmp.path().join("open_in_proc.tmp");
        std::fs::write(&open_file, b"held-open").expect("write");
        let _handle = std::fs::File::open(&open_file).expect("keep fd open");

        let open_set = collect_linux_proc_open_paths(&[tmp.path().to_path_buf()]);
        let canon = std::fs::canonicalize(&open_file).unwrap_or_else(|_| open_file.clone());
        assert!(
            open_set.contains(&open_file) || open_set.contains(&canon),
            "expected open fd {} in /proc open set: {open_set:?}",
            open_file.display()
        );
    }

    #[test]
    fn journal_pacman_flatpak_nix_and_non_overlapping_totals_work() {
        let tmp = TempDir::new().expect("tempdir");
        let cancel = CancellationToken::new();

        // 1. Journal >500M cap vs >7d
        let jdir = tmp.path().join("journal");
        std::fs::create_dir_all(&jdir).unwrap();
        let fresh_j = jdir.join("system.journal");
        std::fs::write(&fresh_j, vec![0u8; 4096]).unwrap();
        let (cap_bytes, _) = estimate_journal_reclaim(&jdir, None, Some(1024), &cancel).unwrap();
        assert!(cap_bytes > 0);
        let (no_excess, _) =
            estimate_journal_reclaim(&jdir, None, Some(500 * 1024 * 1024), &cancel).unwrap();
        assert_eq!(no_excess, 0);

        // 2. Pacman paccache -k 2 vs pacman -Sc
        let pkg_dir = tmp.path().join("pacman/pkg");
        let db_dir = tmp.path().join("pacman/local");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::create_dir_all(db_dir.join("foo-3.0-1")).unwrap();
        for (name, age_secs) in [
            ("foo-1.0-1-x86_64.pkg.tar.zst", 300),
            ("foo-2.0-1-x86_64.pkg.tar.zst", 200),
            ("foo-3.0-1-x86_64.pkg.tar.zst", 100),
        ] {
            let p = pkg_dir.join(name);
            std::fs::write(&p, vec![b'a'; 4096]).unwrap();
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            let ts = SystemTime::now() - Duration::from_secs(age_secs);
            f.set_times(std::fs::FileTimes::new().set_modified(ts))
                .unwrap();
        }
        let (pac_keep2_bytes, pac_keep2_files) =
            estimate_pacman_cache_reclaim(&pkg_dir, None, 2, &cancel).unwrap();
        assert_eq!(pac_keep2_files, 1);
        assert!(pac_keep2_bytes > 0);
        let (pac_sc_bytes, pac_sc_files) =
            estimate_pacman_cache_reclaim(&pkg_dir, Some(&db_dir), 1, &cancel).unwrap();
        assert_eq!(pac_sc_files, 2);
        assert!(pac_sc_bytes > pac_keep2_bytes);

        // 3. Flatpak unused runtime estimate skips used runtimes and repo/objects
        let fp = tmp.path().join("flatpak");
        let app_meta = fp.join("app/org.example.App/x86_64/stable/active");
        std::fs::create_dir_all(&app_meta).unwrap();
        std::fs::write(
            app_meta.join("metadata"),
            "[Application]\nruntime=org.freedesktop.Platform/x86_64/24.08\n",
        )
        .unwrap();
        let used_rt = fp.join("runtime/org.freedesktop.Platform/x86_64/24.08/commit1/files");
        let unused_rt = fp.join("runtime/org.freedesktop.Platform/x86_64/22.08/commit2/files");
        let objs = fp.join("repo/objects/ab");
        for d in [&used_rt, &unused_rt, &objs] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(used_rt.join("lib.so"), vec![1u8; 8192]).unwrap();
        std::fs::write(unused_rt.join("old.so"), vec![2u8; 4096]).unwrap();
        std::fs::write(objs.join("deadbeef.file"), vec![3u8; 65_536]).unwrap();
        let (fp_bytes, fp_cnt) = measure_flatpak_unused_reclaim(&fp, &cancel).unwrap();
        assert_eq!(fp_cnt, 1);
        assert!(fp_bytes > 0 && fp_bytes < 16_384);

        // 4. Nix prunable generation estimate
        let store_old = tmp.path().join("nix/store/aaa-old");
        let store_kept = tmp.path().join("nix/store/bbb-kept");
        std::fs::create_dir_all(&store_old).unwrap();
        std::fs::create_dir_all(&store_kept).unwrap();
        std::fs::write(store_old.join("bin"), vec![4u8; 4096]).unwrap();
        std::fs::write(store_kept.join("bin"), vec![5u8; 8192]).unwrap();
        let gens = vec![
            NixGenerationEntry {
                profile_dir: tmp.path().join("profiles"),
                profile_name: "profile".to_string(),
                generation: 1,
                symlink_path: tmp.path().join("profiles/profile-1-link"),
                store_target: Some(store_old),
                rank_newest_first: 1,
                is_latest_n_kept: false,
                is_current_system: false,
                is_booted_system: false,
                is_active_user_profile: false,
                prunable: true,
                protection_reasons: Vec::new(),
            },
            NixGenerationEntry {
                profile_dir: tmp.path().join("profiles"),
                profile_name: "profile".to_string(),
                generation: 2,
                symlink_path: tmp.path().join("profiles/profile-2-link"),
                store_target: Some(store_kept),
                rank_newest_first: 0,
                is_latest_n_kept: true,
                is_current_system: false,
                is_booted_system: false,
                is_active_user_profile: false,
                prunable: false,
                protection_reasons: Vec::new(),
            },
        ];
        let (nix_bytes, nix_cnt) = measure_nix_prunable_estimate(&gens, None, &cancel).unwrap();
        assert_eq!(nix_cnt, 1);
        assert!(nix_bytes > 0);

        // 5. Non-overlapping totals
        let mk = |id: &str, size_bytes: u64| CleanItem {
            id: id.to_string(),
            cleaner_id: "system.linux".to_string(),
            label: id.to_string(),
            path: PathBuf::from("/tmp/x"),
            allowed_root: None,
            size_bytes,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "true".to_string(),
                args: Vec::new(),
            },
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        let total = compute_linux_non_overlapping_bytes(&[
            mk("system.linux:journalctl", 300),
            mk("system.linux:journalctl_size", 500),
            mk("system.linux:paccache", 200),
            mk("system.linux:pacman", 700),
            mk("system.linux:nix", 900),
            mk("system.linux:nix_nh_clean", 900),
            mk("system.linux:nix_gen_profile_x", 400),
            mk("system.linux:yay", 50),
        ]);
        assert_eq!(total, 500 + 700 + 900 + 50);
    }
}
