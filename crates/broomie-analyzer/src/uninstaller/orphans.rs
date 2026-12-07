use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::{OsKind, PlatformProfile, StandardPaths};
use jwalk::WalkDir;

use super::{
    InstalledApp, InstalledAppIndex, OrphanedAppEntry, RemnantConfidence, RemnantKind,
    SYSTEM_OR_SELF_ALLOWLIST_EXACT, entry_size_bytes, is_system_or_self_entry,
    linux::linux_orphan_candidates, macos::macos_orphan_candidates, strip_bundle_entry_suffix,
    windows::windows_orphan_candidates,
};

const ORPHAN_ALLOWLIST_EXACT: &[&str] = &[
    // Windows %LOCALAPPDATA% system containers (also covered via SYSTEM_OR_SELF_ALLOWLIST_EXACT)
    "programs",
    "packages",
    "byhost",
    "mobilesync",
    // Desktop environments & compositors
    "gnome",
    "kde",
    "kde.org",
    "plasma",
    "kwin",
    "kdedefaults",
    "xfce4",
    "hypr",
    "hyprland",
    "omarchy",
    "sway",
    "waybar",
    "i3",
    // Shared OS & major umbrella vendors
    "adobe",
    "google",
    "mozilla",
    "canonical",
    "redhat",
    "archlinux",
    "intel",
    "nvidia",
    "amd",
    "vulkan",
    "mesa",
    // Toolchains, runtimes & core CLI tools
    "aws",
    "kube",
    "gcloud",
    "gh",
    "gpg",
    "cargo",
    "rustup",
    "mise",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "nvm",
    "fnm",
    "node",
    "nodejs",
    "deno",
    "go",
    "golang",
    "python",
    "pip",
    "pipx",
    "uv",
    "poetry",
    "pyenv",
    "conda",
    "ruby",
    "rbenv",
    "rvm",
    "gem",
    "java",
    "jdk",
    "maven",
    "gradle",
    "dotnet",
    "nuget",
    "php",
    "composer",
    "docker",
    "podman",
    "containers",
    "kubectl",
    "helm",
    "terraform",
    "ansible",
    "homebrew",
    "brew",
    "cmake",
    "ccache",
    "sccache",
    "vim",
    "nvim",
    "neovim",
    "emacs",
    "tmux",
    "zsh",
    "bash",
    "fish",
    "starship",
    // AI coding agents & editors
    "claude",
    "claude-code",
    "codex",
    "gemini",
    "opencode",
    "cursor",
    "antigravity",
];

pub(super) fn is_orphaned_data_allowlisted(raw_name: &str) -> bool {
    if is_system_or_self_entry(raw_name) {
        return true;
    }
    let lower = raw_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    let without_dot = lower.strip_prefix('.').unwrap_or(&lower);
    let stem = strip_bundle_entry_suffix(without_dot).to_ascii_lowercase();

    if SYSTEM_OR_SELF_ALLOWLIST_EXACT.contains(&lower.as_str())
        || SYSTEM_OR_SELF_ALLOWLIST_EXACT.contains(&without_dot)
        || SYSTEM_OR_SELF_ALLOWLIST_EXACT.contains(&stem.as_str())
        || ORPHAN_ALLOWLIST_EXACT.contains(&lower.as_str())
        || ORPHAN_ALLOWLIST_EXACT.contains(&without_dot)
        || ORPHAN_ALLOWLIST_EXACT.contains(&stem.as_str())
    {
        return true;
    }

    let prefix_check = |s: &str| {
        s.starts_with("com.apple.")
            || s.starts_with("group.com.apple.")
            || s.contains(".com.apple.")
            || s.starts_with("org.freedesktop.")
            || s.starts_with("org.gnome.")
            || s.starts_with("gnome-")
            || s.starts_with("org.kde.")
            || s.starts_with("kde-")
            || s.starts_with("hypr")
            || s.starts_with("omarchy")
            || s.starts_with("systemd-")
    };

    prefix_check(&lower) || prefix_check(without_dot) || prefix_check(&stem)
}

fn strip_non_bundle_dot_suffix(raw: &str) -> &str {
    let trimmed = raw.trim();
    for suffix in [
        ".savedState",
        ".savedstate",
        ".binarycookies",
        ".plist",
        ".desktop",
        ".exe",
        ".bom",
    ] {
        if let Some(prefix) = trimmed.strip_suffix(suffix) {
            return prefix;
        }
        if trimmed.len() > suffix.len() {
            let split_at = trimmed.len() - suffix.len();
            if trimmed.is_char_boundary(split_at)
                && trimmed[split_at..].eq_ignore_ascii_case(suffix)
            {
                return &trimmed[..split_at];
            }
        }
    }
    trimmed
}

fn is_reverse_dns_bundle_id(raw_name: &str) -> bool {
    let stripped = strip_non_bundle_dot_suffix(raw_name);
    if stripped.is_empty()
        || stripped.contains(' ')
        || stripped.contains('/')
        || stripped.contains('\\')
    {
        return false;
    }
    let lower = stripped.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() < 3 {
        return false;
    }

    // Handle macOS `group.com.vendor.app` or `<10-char TEAMID>.com.vendor.app`.
    let is_team_prefix = parts[0].len() == 10
        && parts[0].chars().all(|c| c.is_ascii_alphanumeric())
        && parts.len() >= 4;
    let core_parts = if parts[0] == "group" || is_team_prefix {
        &parts[1..]
    } else {
        &parts[..]
    };

    if core_parts.len() < 3 {
        return false;
    }

    let valid_tld = matches!(
        core_parts[0],
        "com"
            | "org"
            | "net"
            | "io"
            | "app"
            | "dev"
            | "me"
            | "co"
            | "ai"
            | "sh"
            | "so"
            | "gg"
            | "tv"
            | "cc"
            | "uk"
            | "de"
            | "fr"
            | "jp"
            | "cn"
            | "au"
            | "ca"
            | "nl"
            | "se"
            | "ch"
            | "ru"
            | "edu"
            | "gov"
            | "mil"
            | "local"
            | "xyz"
            | "tech"
            | "info"
    );

    valid_tld
        && core_parts.iter().all(|seg| {
            !seg.is_empty()
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

fn is_low_confidence_folder_name(raw_name: &str) -> bool {
    if is_reverse_dns_bundle_id(raw_name) {
        return false;
    }
    let trimmed = raw_name.trim().trim_start_matches('.');
    let stem = strip_bundle_entry_suffix(trimmed).to_ascii_lowercase();
    if stem.is_empty() {
        return true;
    }

    let alnum_len = stem.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    if alnum_len <= 2 || stem.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }

    // 2-segment domain-like namespace (e.g. `com.vendor` with no app segment).
    let dot_parts: Vec<&str> = stem.split('.').filter(|s| !s.is_empty()).collect();
    if dot_parts.len() == 2
        && matches!(
            dot_parts[0],
            "com" | "org" | "net" | "io" | "app" | "dev" | "co"
        )
    {
        return true;
    }

    // UUID-like directory names (e.g. `550e8400-e29b-41d4-a716-446655440000`).
    if stem.len() >= 32
        && stem.contains('-')
        && stem.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return true;
    }

    const GENERIC_OR_VENDOR_WORDS: &[&str] = &[
        "app",
        "apps",
        "tmp",
        "temp",
        "bin",
        "lib",
        "libs",
        "doc",
        "docs",
        "dev",
        "old",
        "new",
        "log",
        "logs",
        "cfg",
        "conf",
        "config",
        "configs",
        "dat",
        "data",
        "bak",
        "backup",
        "backups",
        "cache",
        "caches",
        "state",
        "misc",
        "other",
        "common",
        "shared",
        "default",
        "profile",
        "profiles",
        "plugin",
        "plugins",
        "extension",
        "extensions",
        "addon",
        "addons",
        "script",
        "scripts",
        "asset",
        "assets",
        "resource",
        "resources",
        "media",
        "store",
        "storage",
        "database",
        "databases",
        "session",
        "sessions",
        "crash",
        "crashes",
        "report",
        "reports",
        "update",
        "updates",
        "updater",
        "installer",
        "installers",
        "helper",
        "helpers",
        "service",
        "services",
        "agent",
        "agents",
        "daemon",
        "daemons",
        "client",
        "clients",
        "server",
        "servers",
        "public",
        "private",
        "test",
        "tests",
        "staging",
        "prod",
        "sys",
        "run",
        "api",
        "sdk",
        "cli",
        "gui",
        "web",
        "etc",
        "var",
        "usr",
        "opt",
        "src",
        "out",
        "files",
        "work",
        "stuff",
        "unknown",
        "untitled",
        // Vendor-like umbrella words
        "vendor",
        "vendors",
        "company",
        "corporate",
        "enterprise",
        "software",
        "studio",
        "studios",
        "labs",
        "technologies",
        "systems",
        "solutions",
        "interactive",
        "digital",
        "creative",
        "electronics",
        "electronicarts",
        "jetbrains",
        "autodesk",
        "corel",
        "oracle",
        "vmware",
        "parallels",
        "citrix",
        "intuit",
        "atlassian",
        "hashicorp",
        "valve",
    ];
    if GENERIC_OR_VENDOR_WORDS.contains(&stem.as_str()) {
        return true;
    }

    let words: Vec<&str> = stem
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    if words.len() >= 2
        && let Some(&last) = words.last()
        && matches!(
            last,
            "inc"
                | "llc"
                | "ltd"
                | "corp"
                | "gmbh"
                | "software"
                | "studios"
                | "technologies"
                | "systems"
                | "solutions"
                | "interactive"
                | "labs"
                | "group"
        )
    {
        return true;
    }

    false
}

fn is_entry_stale_over_days(path: &Path, days: u64) -> bool {
    use std::time::{Duration, SystemTime};

    let threshold = Duration::from_secs(days.saturating_mul(86_400));
    let now = SystemTime::now();

    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };

    if !meta.is_dir() {
        return meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > threshold);
    }

    // For directories, check the newest file mtime inside (bounded). Fail safe (`false`)
    // whenever `max_depth(3)` or the 512-entry cap is hit, or an entry cannot be read,
    // so active directories with deep or numerous files are never falsely marked stale/High.
    let mut newest_file_mtime: Option<SystemTime> = None;
    let mut visited = 0usize;
    for entry in WalkDir::new(path)
        .parallelism(jwalk::Parallelism::Serial)
        .max_depth(4)
        .skip_hidden(false)
        .follow_links(false)
    {
        visited += 1;
        if visited > 512 {
            return false;
        }
        let Ok(e) = entry else {
            return false;
        };
        if e.depth() > 3 {
            return false;
        }
        if e.file_type().is_file()
            && let Ok(m) = e.metadata()
            && let Ok(mod_t) = m.modified()
        {
            newest_file_mtime = Some(match newest_file_mtime {
                Some(prev) if prev >= mod_t => prev,
                _ => mod_t,
            });
        }
    }

    let ref_mtime = newest_file_mtime.or_else(|| meta.modified().ok());
    ref_mtime
        .and_then(|m| now.duration_since(m).ok())
        .is_some_and(|age| age > threshold)
}

fn remnant_kind_tag(kind: RemnantKind) -> &'static str {
    match kind {
        RemnantKind::Config => "config",
        RemnantKind::Cache => "cache",
        RemnantKind::Data => "data",
        RemnantKind::Log => "log",
        RemnantKind::LaunchAgent => "launch_agent",
    }
}

pub(super) fn make_orphan_id(kind: RemnantKind, key_str: &str) -> String {
    let hash = blake3::hash(key_str.as_bytes());
    let hex = hash.to_hex();
    let short = &hex.as_str()[..12];
    format!("orphan:{}:{short}", remnant_kind_tag(kind))
}

fn matches_any_installed_app_or_sibling(
    raw_name: &str,
    dot_boundary_only: bool,
    installed_index: &InstalledAppIndex,
) -> bool {
    if installed_index.matches_dot_boundary(raw_name) {
        return true;
    }

    if installed_index.shares_bundle_product_prefix(raw_name) {
        return true;
    }

    if dot_boundary_only {
        return false;
    }

    installed_index.matches_name_or_token(raw_name)
}

/// Scans platform-appropriate application data roots for orphaned leftovers and scores confidence.
///
/// - `High` (`selected_by_default = true`): reverse-DNS bundle-ID format or stale (`mtime > 30 days`)
///   uninstalled app folder with no matching installed app or sibling.
/// - `Medium` (`selected_by_default = false`): standalone app-named folder with no installed match.
/// - `Low` (`selected_by_default = false`): ambiguous, short, or vendor-like folder.
///
/// Results are sorted by `confidence` descending, then `size_bytes` descending.
pub fn find_orphaned_app_data(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    installed_apps: &[InstalledApp],
) -> Vec<OrphanedAppEntry> {
    let candidates: Vec<(PathBuf, RemnantKind, bool)> = match &profile.os {
        OsKind::MacOs { .. } => macos_orphan_candidates(paths),
        OsKind::Linux(_) => linux_orphan_candidates(paths),
        OsKind::Windows { .. } => windows_orphan_candidates(paths),
    };

    let installed_index = InstalledAppIndex::new(installed_apps);
    let mut visited_roots = HashSet::new();
    let mut visited_paths = HashSet::new();
    let mut entries = Vec::new();

    for (root, kind, dot_boundary_only) in candidates {
        if !visited_roots.insert(root.clone()) || !root.is_dir() {
            continue;
        }
        let Ok(read_dir) = std::fs::read_dir(&root) else {
            continue;
        };

        for dir_entry in read_dir.flatten() {
            let path = dir_entry.path();
            if !visited_paths.insert(path.clone()) {
                continue;
            }
            let Some(raw_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            if is_orphaned_data_allowlisted(raw_name) {
                continue;
            }

            if matches_any_installed_app_or_sibling(raw_name, dot_boundary_only, &installed_index) {
                continue;
            }

            let stripped = if is_reverse_dns_bundle_id(raw_name) {
                strip_non_bundle_dot_suffix(raw_name)
            } else {
                strip_bundle_entry_suffix(raw_name)
            };
            let app_guess = if stripped.is_empty() {
                raw_name.to_string()
            } else {
                stripped.to_string()
            };

            let (confidence, reason) = if is_low_confidence_folder_name(raw_name) {
                (
                    RemnantConfidence::Low,
                    "Ambiguous, short, or vendor-like name; manual review recommended".to_string(),
                )
            } else if is_reverse_dns_bundle_id(raw_name) {
                (
                    RemnantConfidence::High,
                    "Reverse-DNS bundle identifier with no matching installed app or sibling"
                        .to_string(),
                )
            } else if is_entry_stale_over_days(&path, 30) {
                (
                    RemnantConfidence::High,
                    "Uninstalled app data with no matching installed app or sibling and mtime > 30 days"
                        .to_string(),
                )
            } else {
                (
                    RemnantConfidence::Medium,
                    "Standalone app-named entry with no matching installed app (modified within 30 days)"
                        .to_string(),
                )
            };

            let selected_by_default = matches!(
                confidence,
                RemnantConfidence::Definite | RemnantConfidence::High
            );
            let size_bytes = entry_size_bytes(&path);
            let id = make_orphan_id(kind, &path.to_string_lossy());

            entries.push(OrphanedAppEntry {
                id,
                app_guess,
                path,
                size_bytes,
                kind,
                confidence,
                reason,
                selected_by_default,
            });
        }
    }

    entries.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    entries
}

/// Scans orphaned application data with Uninstaller 2.0 4-tier BCU confidence scoring.
///
/// Preserves all existing `High`/`Medium`/`Low` scoring from [`find_orphaned_app_data`], and
/// emits [`RemnantConfidence::Definite`] (`selected_by_default = true`) when an entry has zero
/// active config references and is backed by either:
/// 1. An [`InstallDiffReport`] snapshot diff (`install_traces`), or
/// 2. A curated [`AppBlueprintCatalog`] exact Bundle-ID / GUID match.
pub fn find_orphaned_app_data_with_traces(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    installed_apps: &[InstalledApp],
    install_traces: &[crate::install_trace::InstallDiffReport],
    catalog: Option<&super::blueprints::AppBlueprintCatalog>,
) -> Vec<OrphanedAppEntry> {
    let mut entries = find_orphaned_app_data(profile, paths, installed_apps);
    if install_traces.is_empty() && catalog.is_none() {
        return entries;
    }

    let installed_index = InstalledAppIndex::new(installed_apps);
    let mut seen_paths: HashSet<PathBuf> = entries.iter().map(|e| e.path.clone()).collect();

    let trace_is_uninstalled = |app_name: &str| -> bool {
        let exact_installed = installed_apps.iter().any(|app| {
            app.name.eq_ignore_ascii_case(app_name) || app.identifier.eq_ignore_ascii_case(app_name)
        });
        !exact_installed && !matches_any_installed_app_or_sibling(app_name, false, &installed_index)
    };

    // Add any still-existing regular/dir paths recorded by an Install-Trace diff whose app is not installed.
    for trace in install_traces {
        if !trace_is_uninstalled(&trace.app_name) {
            continue;
        }
        for added in &trace.added_paths {
            let Ok(meta) = std::fs::symlink_metadata(&added.path) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || super::is_system_scoped_path(&added.path)
                || super::remnants::is_protected_parent_or_personal_dir(&added.path, paths)
                || !seen_paths.insert(added.path.clone())
            {
                continue;
            }
            let raw_name = added
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&trace.app_name);
            if is_orphaned_data_allowlisted(raw_name)
                || matches_any_installed_app_or_sibling(raw_name, false, &installed_index)
            {
                continue;
            }
            let kind = super::blueprints::classify_remnant_kind(&added.path);
            let size_bytes = entry_size_bytes(&added.path);
            let id = make_orphan_id(kind, &added.path.to_string_lossy());
            entries.push(OrphanedAppEntry {
                id,
                app_guess: trace.app_name.clone(),
                path: added.path.clone(),
                size_bytes,
                kind,
                confidence: RemnantConfidence::High,
                reason: format!(
                    "Tracked in install trace '{}' ({}) for uninstalled app",
                    trace.app_name, trace.trace_id
                ),
                selected_by_default: true,
            });
        }
    }

    for entry in &mut entries {
        if std::fs::symlink_metadata(&entry.path).is_ok_and(|m| m.file_type().is_symlink())
            || super::is_system_scoped_path(&entry.path)
            || super::remnants::is_protected_parent_or_personal_dir(&entry.path, paths)
        {
            continue;
        }

        let mut ref_tokens = vec![entry.app_guess.clone()];
        if let Some(fname) = entry.path.file_name().and_then(|n| n.to_str())
            && !fname.eq_ignore_ascii_case(&entry.app_guess)
        {
            ref_tokens.push(fname.to_string());
        }
        let has_active_refs = !super::scan_config_references(&paths.home, &ref_tokens).is_empty();
        if has_active_refs {
            continue;
        }

        let trace_match = install_traces.iter().find(|trace| {
            trace_is_uninstalled(&trace.app_name)
                && trace.added_paths.iter().any(|added| {
                    std::fs::symlink_metadata(&added.path)
                        .is_ok_and(|m| !m.file_type().is_symlink())
                        && (entry.path == added.path || entry.path.starts_with(&added.path))
                })
        });
        if let Some(trace) = trace_match {
            entry.confidence = RemnantConfidence::Definite;
            entry.selected_by_default = true;
            entry.reason = format!(
                "Backed by Install-Trace diff ('{}') with zero active references",
                trace.trace_id
            );
            continue;
        }

        if let Some(cat) = catalog {
            let raw_name = entry
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&entry.app_guess);
            let matched_bp = cat
                .match_exact_bundle_id_or_guid(raw_name)
                .or_else(|| cat.match_exact_bundle_id_or_guid(&entry.app_guess));
            if let Some(bp) = matched_bp {
                let bp_paths = cat.resolve_existing_paths(bp, paths, Some(&profile.os));
                let path_matches_bp = bp_paths
                    .iter()
                    .any(|(bp_path, _)| entry.path == *bp_path || entry.path.starts_with(bp_path));
                if path_matches_bp || is_reverse_dns_bundle_id(raw_name) {
                    entry.confidence = RemnantConfidence::Definite;
                    entry.selected_by_default = true;
                    entry.reason = format!(
                        "Matched curated App Blueprint '{}' with exact Bundle-ID/GUID and zero active references",
                        bp.name
                    );
                }
            }
        }
    }

    entries.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });

    entries
}
