use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use broomie_platform::{PackageManager, PlatformProfile, StandardPaths};
use chrono::{DateTime, NaiveDateTime, Utc};

use super::{
    AppSource, InstalledApp, RemnantKind, is_real_home, parent_or_self_for_app_root,
    path_install_timestamp, run_command_optional, run_command_optional_c_locale,
};

pub(super) fn collect_linux_installed_apps(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    apps: &mut Vec<InstalledApp>,
) {
    let mut resolver = LinuxIconThemeResolver::for_paths(paths);
    let desktop_icon_lookup = collect_linux_desktop_apps(paths, &mut resolver, apps);

    let pkg_start_idx = apps.len();
    if profile.has_pkg_manager(PackageManager::Pacman)
        && let Some(out) = run_command_optional_c_locale("pacman", &["-Qi"])
    {
        apps.extend(parse_pacman_qi(&out));
    }
    if profile.has_pkg_manager(PackageManager::Apt)
        && let Some(out) = run_command_optional(
            "dpkg-query",
            &["-W", "-f=${Package}\t${Version}\t${Installed-Size}\n"],
        )
    {
        apps.extend(parse_dpkg_query(&out));
    }
    if profile.has_pkg_manager(PackageManager::Dnf)
        && let Some(out) = run_command_optional(
            "rpm",
            &[
                "-qa",
                "--queryformat",
                "%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\t%{INSTALLTIME}\n",
            ],
        )
    {
        apps.extend(parse_rpm_qa(&out));
    } else if broomie_platform::find_executable_in_enriched_path("zypper").is_some()
        && let Some(out) = run_command_optional(
            "rpm",
            &[
                "-qa",
                "--queryformat",
                "%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\t%{INSTALLTIME}\n",
            ],
        )
    {
        apps.extend(parse_rpm_qa(&out));
    }
    if profile.has_pkg_manager(PackageManager::Flatpak)
        && let Some(out) = run_command_optional(
            "flatpak",
            &["list", "--app", "--columns=name,application,version,size"],
        )
    {
        apps.extend(parse_flatpak_list(&out));
    }
    if (profile.has_pkg_manager(PackageManager::Snap)
        || broomie_platform::find_executable_in_enriched_path("snap").is_some())
        && let Some(out) = run_command_optional("snap", &["list"])
    {
        apps.extend(parse_snap_list(&out));
    }
    if (profile.has_pkg_manager(PackageManager::Nix)
        || broomie_platform::find_executable_in_enriched_path("nix-env").is_some())
        && let Some(out) = run_command_optional("nix-env", &["-q"])
    {
        apps.extend(parse_nix_env_q(&out));
    }
    if broomie_platform::find_executable_in_enriched_path("apk").is_some()
        && let Some(out) = run_command_optional("apk", &["info", "-v"])
    {
        apps.extend(parse_apk_info_v(&out));
    }
    if broomie_platform::find_executable_in_enriched_path("xbps-query").is_some()
        && let Some(out) = run_command_optional("xbps-query", &["-l"])
    {
        apps.extend(parse_xbps_query_l(&out));
    }

    // Enrich package-manager and Flatpak entries using the already-parsed `.desktop` icon map
    // (zero extra filesystem walks for pacman/apt/dnf) plus direct Flatpak app-ID icon lookup.
    for app in &mut apps[pkg_start_idx..] {
        if app.icon_path.is_some() {
            continue;
        }
        let id_lower = app.identifier.to_ascii_lowercase();
        if let Some(icon) = lookup_desktop_icon_for_pkg(&desktop_icon_lookup, &id_lower) {
            app.icon_path = Some(icon);
        } else if app.source == AppSource::Flatpak {
            app.icon_path = resolver.resolve(&app.identifier);
        }
    }
}

pub(super) fn linux_remnant_candidates(
    paths: &StandardPaths,
) -> Vec<(PathBuf, RemnantKind, bool, bool)> {
    vec![(
        paths.home.join(".var").join("app"),
        RemnantKind::Data,
        false,
        true,
    )]
}

pub(super) fn linux_orphan_candidates(paths: &StandardPaths) -> Vec<(PathBuf, RemnantKind, bool)> {
    vec![
        (
            parent_or_self_for_app_root(&paths.config_dir),
            RemnantKind::Config,
            false,
        ),
        (paths.home.join(".config"), RemnantKind::Config, false),
        (
            parent_or_self_for_app_root(&paths.data_dir),
            RemnantKind::Data,
            false,
        ),
        (
            paths.home.join(".local").join("share"),
            RemnantKind::Data,
            false,
        ),
        (
            parent_or_self_for_app_root(&paths.cache_dir),
            RemnantKind::Cache,
            false,
        ),
        (paths.home.join(".cache"), RemnantKind::Cache, false),
    ]
}

fn xdg_data_root(paths: &StandardPaths) -> PathBuf {
    if paths.data_dir.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(parent) = paths.data_dir.parent()
    {
        return parent.to_path_buf();
    }
    paths.home.join(".local").join("share")
}

const LINUX_ICON_EXTENSIONS: &[&str] = &["png", "svg", "svgz", "ico", "webp", "jpg", "jpeg", "bmp"];
const LINUX_SCALABLE_EXTENSIONS: &[&str] = &["svg", "svgz", "png"];

const PREFERRED_THEME_SUBDIRS: &[&str] = &[
    // Primary apps context ordered by crispness for 28-48pt @1x-2x UI rendering
    "128x128/apps",
    "64x64/apps",
    "96x96/apps",
    "scalable/apps",
    "256x256/apps",
    "48x48/apps",
    "128x128@2/apps",
    "64x64@2/apps",
    "512x512/apps",
    "32x32/apps",
    // Breeze-style `{context}/{size}` layout
    "apps/64",
    "apps/48",
    "apps/scalable",
    "apps/128",
    "apps/32",
    // Secondary desktop contexts occasionally referenced by `.desktop` `Icon=` keys
    "128x128/categories",
    "64x64/categories",
    "scalable/categories",
    "48x48/categories",
    "128x128/devices",
    "64x64/devices",
    "scalable/devices",
    "48x48/devices",
    "128x128/mimetypes",
    "64x64/mimetypes",
    "scalable/mimetypes",
    "48x48/mimetypes",
    "128x128/places",
    "64x64/places",
    "scalable/places",
    "48x48/places",
    "scalable/status",
    "scalable/actions",
    "preferences/32",
    "devices/64",
    "places/64",
];

const FALLBACK_ICON_THEMES: &[&str] = &[
    "hicolor",
    "Papirus",
    "Papirus-Dark",
    "Adwaita",
    "breeze",
    "breeze-dark",
    "Yaru",
];

fn is_supported_icon_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            LINUX_ICON_EXTENSIONS
                .iter()
                .any(|allowed| ext.eq_ignore_ascii_case(allowed))
        })
}

fn resolve_absolute_icon_path(raw: &str) -> Option<PathBuf> {
    let p = Path::new(raw);
    if !p.is_absolute() {
        return None;
    }
    if p.is_file() && is_supported_icon_ext(p) {
        return Some(p.to_path_buf());
    }
    if p.extension().is_none() {
        for ext in ["png", "svg", "svgz", "ico"] {
            let candidate = PathBuf::from(format!("{raw}.{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn read_gtk_icon_theme(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("gtk-icon-theme-name")
        {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn read_kde_icon_theme(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let mut in_icons = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_icons = trimmed == "[Icons]";
            continue;
        }
        if in_icons
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "Theme"
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn detect_active_linux_icon_theme(paths: &StandardPaths) -> Option<String> {
    let config_root = parent_or_self_for_app_root(&paths.config_dir);
    for candidate in [
        config_root.join("gtk-4.0").join("settings.ini"),
        config_root.join("gtk-3.0").join("settings.ini"),
        paths
            .home
            .join(".config")
            .join("gtk-4.0")
            .join("settings.ini"),
        paths
            .home
            .join(".config")
            .join("gtk-3.0")
            .join("settings.ini"),
    ] {
        if let Some(theme) = read_gtk_icon_theme(&candidate) {
            return Some(theme);
        }
    }
    for candidate in [
        config_root.join("kdeglobals"),
        paths.home.join(".config").join("kdeglobals"),
    ] {
        if let Some(theme) = read_kde_icon_theme(&candidate) {
            return Some(theme);
        }
    }
    None
}

pub(super) fn read_theme_inherits(icon_roots: &[PathBuf], theme: &str) -> Vec<String> {
    let mut inherited = Vec::new();
    for root in icon_roots {
        let index_path = root.join(theme).join("index.theme");
        let Ok(content) = std::fs::read_to_string(&index_path) else {
            continue;
        };
        let mut in_icon_theme = false;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_icon_theme = trimmed == "[Icon Theme]";
                continue;
            }
            if !in_icon_theme {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == "Inherits"
            {
                for parent in v.split(',') {
                    let p = parent.trim();
                    if !p.is_empty()
                        && p != "."
                        && !p.contains("..")
                        && !p.contains(['/', '\\', '\0'])
                        && !inherited.iter().any(|existing: &String| existing == p)
                    {
                        inherited.push(p.to_string());
                    }
                }
            }
        }
        if !inherited.is_empty() {
            break;
        }
    }
    inherited
}

fn expand_theme_chain(icon_roots: &[PathBuf], seeds: &[String]) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();

    for seed in seeds {
        let s = seed.trim();
        if !s.is_empty() && visited.insert(s.to_string()) {
            queue.push_back(s.to_string());
        }
    }
    while let Some(theme) = queue.pop_front() {
        ordered.push(theme.clone());
        if ordered.len() >= 12 {
            break;
        }
        for parent in read_theme_inherits(icon_roots, &theme) {
            if visited.insert(parent.clone()) {
                queue.push_back(parent);
            }
        }
    }
    for fallback in FALLBACK_ICON_THEMES {
        if visited.insert((*fallback).to_string()) {
            ordered.push((*fallback).to_string());
        }
    }
    ordered
}

struct LinuxIconThemeResolver {
    /// Existing theme subdirectories `(dir, is_scalable)` ordered by theme & size priority.
    search_dirs: Vec<(PathBuf, bool)>,
    /// Existing flat pixmaps directories.
    pixmap_dirs: Vec<PathBuf>,
    /// Per-scan memoization cache keyed by raw `Icon=` value.
    cache: HashMap<String, Option<PathBuf>>,
}

impl LinuxIconThemeResolver {
    fn for_paths(paths: &StandardPaths) -> Self {
        let data_root = xdg_data_root(paths);
        let mut icon_roots = Vec::new();
        let mut pixmap_roots = Vec::new();
        let push_unique = |list: &mut Vec<PathBuf>, path: PathBuf| {
            if path.is_dir() && !list.contains(&path) {
                list.push(path);
            }
        };

        push_unique(&mut icon_roots, data_root.join("icons"));
        push_unique(&mut icon_roots, paths.home.join(".icons"));
        push_unique(
            &mut icon_roots,
            data_root
                .join("flatpak")
                .join("exports")
                .join("share")
                .join("icons"),
        );
        push_unique(&mut pixmap_roots, data_root.join("pixmaps"));

        if is_real_home(&paths.home) {
            push_unique(
                &mut icon_roots,
                PathBuf::from("/var/lib/flatpak/exports/share/icons"),
            );
            if let Ok(xdg_dirs) = std::env::var("XDG_DATA_DIRS") {
                for dir in xdg_dirs.split(':').filter(|s| !s.is_empty()) {
                    let base = PathBuf::from(dir);
                    push_unique(&mut icon_roots, base.join("icons"));
                    push_unique(&mut pixmap_roots, base.join("pixmaps"));
                }
            }
            push_unique(&mut icon_roots, PathBuf::from("/usr/local/share/icons"));
            push_unique(&mut icon_roots, PathBuf::from("/usr/share/icons"));
            push_unique(&mut pixmap_roots, PathBuf::from("/usr/local/share/pixmaps"));
            push_unique(&mut pixmap_roots, PathBuf::from("/usr/share/pixmaps"));
        }

        let mut seeds = Vec::new();
        if let Some(active) = detect_active_linux_icon_theme(paths) {
            seeds.push(active);
        }
        Self::from_roots(&icon_roots, &pixmap_roots, &seeds)
    }

    fn from_roots(
        icon_roots: &[PathBuf],
        pixmap_roots: &[PathBuf],
        preferred_themes: &[String],
    ) -> Self {
        let themes = expand_theme_chain(icon_roots, preferred_themes);
        let mut search_dirs = Vec::new();
        let mut seen_dirs = HashSet::new();

        for theme in &themes {
            for root in icon_roots {
                let theme_root = root.join(theme);
                if !theme_root.is_dir() {
                    continue;
                }
                for rel in PREFERRED_THEME_SUBDIRS {
                    let dir = theme_root.join(rel);
                    if dir.is_dir() && seen_dirs.insert(dir.clone()) {
                        let is_scalable = rel.contains("scalable");
                        search_dirs.push((dir, is_scalable));
                    }
                }
            }
        }

        let pixmap_dirs: Vec<PathBuf> = pixmap_roots
            .iter()
            .filter(|d| d.is_dir())
            .cloned()
            .collect();

        Self {
            search_dirs,
            pixmap_dirs,
            cache: HashMap::new(),
        }
    }

    fn resolve(&mut self, raw_icon: &str) -> Option<PathBuf> {
        let icon = raw_icon.trim();
        if icon.is_empty() {
            return None;
        }
        if let Some(cached) = self.cache.get(icon) {
            return cached.clone();
        }
        let resolved = self.resolve_uncached(icon);
        self.cache.insert(icon.to_string(), resolved.clone());
        resolved
    }

    fn resolve_uncached(&self, icon: &str) -> Option<PathBuf> {
        if Path::new(icon).is_absolute() {
            return resolve_absolute_icon_path(icon);
        }
        // Reject path traversal in themed icon names.
        if icon.contains('/') || icon.contains('\\') || icon.contains("..") {
            return None;
        }

        // Some `.desktop` entries include a filename extension (e.g. `Icon=app.png`).
        let (stem, explicit_ext) = match Path::new(icon).extension().and_then(|e| e.to_str()) {
            Some(ext)
                if LINUX_ICON_EXTENSIONS
                    .iter()
                    .any(|allowed| ext.eq_ignore_ascii_case(allowed)) =>
            {
                let stem = Path::new(icon)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(icon);
                (stem, Some(ext))
            }
            _ => (icon, None),
        };

        for (dir, is_scalable) in &self.search_dirs {
            if let Some(ext) = explicit_ext {
                let exact = dir.join(format!("{stem}.{ext}"));
                if exact.is_file() {
                    return Some(exact);
                }
            }
            let exts = if *is_scalable {
                LINUX_SCALABLE_EXTENSIONS
            } else {
                LINUX_ICON_EXTENSIONS
            };
            for ext in exts {
                let candidate = dir.join(format!("{stem}.{ext}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }

        for pix_dir in &self.pixmap_dirs {
            if let Some(ext) = explicit_ext {
                let exact = pix_dir.join(format!("{stem}.{ext}"));
                if exact.is_file() {
                    return Some(exact);
                }
            }
            for ext in LINUX_ICON_EXTENSIONS {
                let candidate = pix_dir.join(format!("{stem}.{ext}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }

        None
    }
}

/// Resolves a Linux `.desktop` `Icon=` value (absolute path or freedesktop icon theme name)
/// against caller-provided icon theme roots and pixmap directories.
pub fn resolve_linux_icon_in_roots(
    icon_name: &str,
    icon_roots: &[PathBuf],
    pixmap_roots: &[PathBuf],
    preferred_themes: &[&str],
) -> Option<PathBuf> {
    let seeds: Vec<String> = preferred_themes.iter().map(|s| (*s).to_string()).collect();
    let mut resolver = LinuxIconThemeResolver::from_roots(icon_roots, pixmap_roots, &seeds);
    resolver.resolve(icon_name)
}

fn extract_desktop_exec_bin(exec_line: &str) -> Option<String> {
    for raw_token in exec_line.split_whitespace() {
        let token = raw_token.trim_matches('"').trim_matches('\'');
        if token.is_empty() || token == "env" || token.contains('=') {
            continue;
        }
        let bin = Path::new(token)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(token)
            .trim();
        if !bin.is_empty() {
            return Some(bin.to_ascii_lowercase());
        }
    }
    None
}

fn lookup_desktop_icon_for_pkg(
    lookup: &HashMap<String, PathBuf>,
    pkg_lower: &str,
) -> Option<PathBuf> {
    if let Some(p) = lookup.get(pkg_lower) {
        return Some(p.clone());
    }
    for suffix in ["-bin", "-git", "-appimage", "-nightly", "-beta"] {
        if let Some(stripped) = pkg_lower.strip_suffix(suffix)
            && !stripped.is_empty()
            && let Some(p) = lookup.get(stripped)
        {
            return Some(p.clone());
        }
    }
    None
}

fn collect_linux_desktop_apps(
    paths: &StandardPaths,
    resolver: &mut LinuxIconThemeResolver,
    out: &mut Vec<InstalledApp>,
) -> HashMap<String, PathBuf> {
    let data_root = xdg_data_root(paths);
    let mut dirs = vec![
        data_root.join("applications"),
        data_root
            .join("flatpak")
            .join("exports")
            .join("share")
            .join("applications"),
    ];
    if is_real_home(&paths.home) {
        dirs.push(PathBuf::from("/usr/share/applications"));
        dirs.push(PathBuf::from("/usr/local/share/applications"));
        dirs.push(PathBuf::from("/var/lib/flatpak/exports/share/applications"));
    }

    let mut icon_lookup: HashMap<String, PathBuf> = HashMap::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(&path)
                && let Some(mut parsed) = parse_desktop_entry(&content, &path)
            {
                if parsed.app.icon_path.is_none()
                    && let Some(ref icon_name) = parsed.icon_name
                {
                    parsed.app.icon_path = resolver.resolve(icon_name);
                }
                if let Some(ref icon_path) = parsed.app.icon_path {
                    let id_lower = parsed.app.identifier.to_ascii_lowercase();
                    icon_lookup
                        .entry(id_lower.clone())
                        .or_insert_with(|| icon_path.clone());
                    if let Some(last_seg) = id_lower.rsplit('.').next()
                        && last_seg.len() >= 3
                        && last_seg != id_lower
                    {
                        icon_lookup
                            .entry(last_seg.to_string())
                            .or_insert_with(|| icon_path.clone());
                    }
                    if let Some(ref exec_bin) = parsed.exec_bin {
                        icon_lookup
                            .entry(exec_bin.clone())
                            .or_insert_with(|| icon_path.clone());
                    }
                    if let Some(ref wm_class) = parsed.startup_wm_class {
                        icon_lookup
                            .entry(wm_class.to_ascii_lowercase())
                            .or_insert_with(|| icon_path.clone());
                    }
                }
                out.push(parsed.app);
            }
        }
    }
    icon_lookup
}

struct ParsedDesktopEntry {
    app: InstalledApp,
    icon_name: Option<String>,
    exec_bin: Option<String>,
    startup_wm_class: Option<String>,
}

fn parse_desktop_entry(content: &str, path: &Path) -> Option<ParsedDesktopEntry> {
    let mut in_desktop_entry = false;
    let mut name: Option<String> = None;
    let mut icon_name: Option<String> = None;
    let mut exec_line: Option<String> = None;
    let mut startup_wm_class: Option<String> = None;
    let mut entry_type: Option<String> = None;
    let mut no_display = false;
    let mut hidden = false;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "Name" if name.is_none() => name = Some(val.to_string()),
                "Icon" if icon_name.is_none() && !val.is_empty() => {
                    icon_name = Some(val.to_string());
                }
                "Exec" if exec_line.is_none() && !val.is_empty() => {
                    exec_line = Some(val.to_string());
                }
                "StartupWMClass" if startup_wm_class.is_none() && !val.is_empty() => {
                    startup_wm_class = Some(val.to_string());
                }
                "Type" => entry_type = Some(val.to_string()),
                "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
                "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
                _ => {}
            }
        }
    }

    if no_display || hidden {
        return None;
    }
    if let Some(ref t) = entry_type
        && t != "Application"
    {
        return None;
    }

    let identifier = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())?;
    let app_name = name.unwrap_or_else(|| identifier.clone());
    let icon_path = icon_name.as_deref().and_then(resolve_absolute_icon_path);
    let exec_bin = exec_line.as_deref().and_then(extract_desktop_exec_bin);

    Some(ParsedDesktopEntry {
        app: InstalledApp {
            name: app_name,
            identifier,
            version: None,
            install_path: Some(path.to_path_buf()),
            estimated_size_bytes: None,
            installed_at: path_install_timestamp(path),
            source: AppSource::Other,
            icon_path,
        },
        icon_name,
        exec_bin,
        startup_wm_class,
    })
}

/// Parses an XDG `.desktop` file into an [`InstalledApp`].
pub fn parse_desktop_file(content: &str, path: &Path) -> Option<InstalledApp> {
    parse_desktop_entry(content, path).map(|parsed| parsed.app)
}

fn parse_pacman_install_date(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    // Strip trailing timezone abbreviation (e.g. "UTC", "EDT", "ICT") for C-locale pacman dates.
    let without_tz = trimmed
        .rsplit_once(' ')
        .filter(|(_, tz)| tz.chars().all(|c| c.is_ascii_alphabetic()) && tz.len() <= 5)
        .map_or(trimmed, |(head, _)| head.trim());
    for fmt in [
        "%a %d %b %Y %I:%M:%S %p",
        "%a %b %e %H:%M:%S %Y",
        "%a %d %b %Y %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(without_tz, fmt) {
            return Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
        }
    }
    None
}

/// Parses `pacman -Qi` output into [`InstalledApp`] entries.
pub fn parse_pacman_qi(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut size_bytes: Option<u64> = None;
    let mut installed_at: Option<DateTime<Utc>> = None;

    let flush = |apps: &mut Vec<InstalledApp>,
                 name: &mut Option<String>,
                 version: &mut Option<String>,
                 size_bytes: &mut Option<u64>,
                 installed_at: &mut Option<DateTime<Utc>>| {
        if let Some(pkg) = name.take() {
            apps.push(InstalledApp {
                name: pkg.clone(),
                identifier: pkg,
                version: version.take(),
                install_path: None,
                estimated_size_bytes: size_bytes.take(),
                installed_at: installed_at.take(),
                source: AppSource::Pacman,
                icon_path: None,
            });
        } else {
            *version = None;
            *size_bytes = None;
            *installed_at = None;
        }
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(
                &mut apps,
                &mut name,
                &mut version,
                &mut size_bytes,
                &mut installed_at,
            );
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "Name" => name = Some(val.to_string()),
                "Version" => version = Some(val.to_string()),
                "Installed Size" => size_bytes = parse_human_size_to_bytes(val),
                "Install Date" => installed_at = parse_pacman_install_date(val),
                _ => {}
            }
        }
    }
    flush(
        &mut apps,
        &mut name,
        &mut version,
        &mut size_bytes,
        &mut installed_at,
    );
    apps
}

fn parse_human_size_to_bytes(input: &str) -> Option<u64> {
    let mut parts = input.split_whitespace();
    let num: f64 = parts.next()?.parse().ok()?;
    let unit = parts.next().unwrap_or("B").to_ascii_lowercase();
    let mult = match unit.as_str() {
        "b" => 1.0,
        "kib" | "kb" | "k" => 1024.0,
        "mib" | "mb" | "m" => 1024.0 * 1024.0,
        "gib" | "gb" | "g" => 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    Some((num * mult).max(0.0) as u64)
}

/// Parses `dpkg-query -W -f='${Package}\t${Version}\t${Installed-Size}\n'` output.
pub fn parse_dpkg_query(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(pkg) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let size_bytes = cols
            .next()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|kb| kb.saturating_mul(1024));
        apps.push(InstalledApp {
            name: pkg.to_string(),
            identifier: pkg.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: size_bytes,
            installed_at: None,
            source: AppSource::Apt,
            icon_path: None,
        });
    }
    apps
}

/// Parses `rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{SIZE}\n'` output.
pub fn parse_rpm_qa(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(pkg) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let size_bytes = cols.next().and_then(|s| s.trim().parse::<u64>().ok());
        let installed_at = cols
            .next()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .and_then(|secs| DateTime::from_timestamp(secs, 0));
        apps.push(InstalledApp {
            name: pkg.to_string(),
            identifier: pkg.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: size_bytes,
            installed_at,
            source: AppSource::Dnf,
            icon_path: None,
        });
    }
    apps
}

/// Parses `flatpak list --app --columns=name,application,version` output.
pub fn parse_flatpak_list(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split('\t');
        let Some(name) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let id = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(name);
        let version = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let size_bytes = cols
            .next()
            .map(str::trim)
            .and_then(|s| parse_human_size_to_bytes(&s.replace('\u{a0}', " ")));
        apps.push(InstalledApp {
            name: name.to_string(),
            identifier: id.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: size_bytes,
            installed_at: None,
            source: AppSource::Flatpak,
            icon_path: None,
        });
    }
    apps
}

/// Parses `snap list` output into [`InstalledApp`] entries.
pub fn parse_snap_list(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for (idx, line) in output.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (idx == 0 && trimmed.starts_with("Name")) {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        let Some(pkg) = cols.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = cols.next().map(str::to_string);
        apps.push(InstalledApp {
            name: pkg.to_string(),
            identifier: pkg.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::Other,
            icon_path: None,
        });
    }
    apps
}

/// Parses `nix-env -q` output into [`InstalledApp`] entries.
pub fn parse_nix_env_q(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Strip trailing `-<version>` when present (e.g. `ripgrep-14.1.0` -> name `ripgrep`).
        let (name, version) = match trimmed.rsplit_once('-') {
            Some((n, v))
                if !n.is_empty() && v.chars().next().is_some_and(|c| c.is_ascii_digit()) =>
            {
                (n, Some(v.to_string()))
            }
            _ => (trimmed, None),
        };
        apps.push(InstalledApp {
            name: name.to_string(),
            identifier: name.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::Other,
            icon_path: None,
        });
    }
    apps
}

/// Parses `apk info -v` output into [`InstalledApp`] entries.
pub fn parse_apk_info_v(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Format: `<pkg>-<ver>-r<rel>` -> split at `-<digit>` boundary.
        let split_pos = trimmed
            .match_indices('-')
            .find(|&(i, _)| {
                trimmed[i + 1..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit())
            })
            .map(|(i, _)| i);
        let (name, version) = match split_pos {
            Some(i) if i > 0 => (&trimmed[..i], Some(trimmed[i + 1..].to_string())),
            _ => (trimmed, None),
        };
        apps.push(InstalledApp {
            name: name.to_string(),
            identifier: name.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::Other,
            icon_path: None,
        });
    }
    apps
}

/// Parses `xbps-query -l` output into [`InstalledApp`] entries.
pub fn parse_xbps_query_l(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        let _status = cols.next();
        let Some(pkg_ver) = cols.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let (name, version) = match pkg_ver.rsplit_once('-') {
            Some((n, v)) if !n.is_empty() => (n, Some(v.to_string())),
            _ => (pkg_ver, None),
        };
        apps.push(InstalledApp {
            name: name.to_string(),
            identifier: name.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::Other,
            icon_path: None,
        });
    }
    apps
}
