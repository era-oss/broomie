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
    collect_linux_desktop_apps(paths, apps);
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
    }
    if profile.has_pkg_manager(PackageManager::Flatpak)
        && let Some(out) = run_command_optional(
            "flatpak",
            &["list", "--app", "--columns=name,application,version,size"],
        )
    {
        apps.extend(parse_flatpak_list(&out));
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

fn collect_linux_desktop_apps(paths: &StandardPaths, out: &mut Vec<InstalledApp>) {
    let mut dirs = vec![xdg_data_root(paths).join("applications")];
    if is_real_home(&paths.home) {
        dirs.push(PathBuf::from("/usr/share/applications"));
        dirs.push(PathBuf::from("/usr/local/share/applications"));
    }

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
                && let Some(app) = parse_desktop_file(&content, &path)
            {
                out.push(app);
            }
        }
    }
}

/// Parses an XDG `.desktop` file into an [`InstalledApp`].
pub fn parse_desktop_file(content: &str, path: &Path) -> Option<InstalledApp> {
    let mut in_desktop_entry = false;
    let mut name: Option<String> = None;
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

    Some(InstalledApp {
        name: app_name,
        identifier,
        version: None,
        install_path: Some(path.to_path_buf()),
        estimated_size_bytes: None,
        installed_at: path_install_timestamp(path),
        source: AppSource::Other,
    })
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
        });
    }
    apps
}
