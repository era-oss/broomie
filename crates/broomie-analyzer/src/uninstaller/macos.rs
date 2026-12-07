#[cfg(target_os = "macos")]
use std::collections::HashSet;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

use broomie_platform::{PackageManager, PlatformProfile, StandardPaths};

#[cfg(target_os = "macos")]
use super::{
    AppRemnant, InstalledAppIndex, entry_size_bytes, is_real_home, is_system_or_self_entry,
    is_system_scoped_path, matches_app_filter, matches_bundle_id_dot_boundary,
    remnants::{TargetSiblingContext, is_protected_by_installed_sibling},
    strip_bundle_entry_suffix,
};
use super::{
    AppSource, InstalledApp, RemnantKind, is_real_home as shared_is_real_home,
    path_install_timestamp, run_command_optional,
};

pub(super) fn collect_macos_installed_apps(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    apps: &mut Vec<InstalledApp>,
) {
    if shared_is_real_home(&paths.home) {
        collect_macos_app_bundles(Path::new("/Applications"), apps);
        collect_macos_app_bundles(Path::new("/System/Applications"), apps);
        collect_macos_app_bundles(Path::new("/System/Cryptexes/App/System/Applications"), apps);
    }
    collect_macos_app_bundles(&paths.home.join("Applications"), apps);
    if profile.has_pkg_manager(PackageManager::Brew) {
        if let Some(out) = run_command_optional("brew", &["list", "--versions"]) {
            apps.extend(parse_brew_versions(&out));
        }
        if let Some(out) = run_command_optional("brew", &["list", "--cask", "--versions"]) {
            apps.extend(parse_brew_versions(&out));
        }
    }
}

pub(super) fn macos_remnant_candidates_for(
    paths: &StandardPaths,
    app_filtered: bool,
) -> Vec<(PathBuf, RemnantKind, bool, bool)> {
    let library = paths.home.join("Library");
    let mut candidates = vec![
        (
            library.join("Application Support"),
            RemnantKind::Data,
            false,
            false,
        ),
        (library.join("Caches"), RemnantKind::Cache, false, false),
        (library.join("Logs"), RemnantKind::Log, false, false),
        (
            library.join("Preferences"),
            RemnantKind::Config,
            false,
            false,
        ),
        (
            library.join("Preferences").join("ByHost"),
            RemnantKind::Config,
            false,
            true,
        ),
        (
            library.join("LaunchAgents"),
            RemnantKind::LaunchAgent,
            false,
            false,
        ),
        (library.join("Containers"), RemnantKind::Data, false, true),
        (
            library.join("Group Containers"),
            RemnantKind::Data,
            false,
            true,
        ),
        (library.join("WebKit"), RemnantKind::Cache, false, true),
        (
            library.join("HTTPStorages"),
            RemnantKind::Cache,
            false,
            true,
        ),
        (
            library.join("Saved Application State"),
            RemnantKind::Log,
            false,
            true,
        ),
        (
            library.join("Application Scripts"),
            RemnantKind::Data,
            false,
            true,
        ),
    ];

    if shared_is_real_home(&paths.home) {
        candidates.push((
            PathBuf::from("/Library/LaunchDaemons"),
            RemnantKind::LaunchAgent,
            true,
            false,
        ));
        candidates.push((
            PathBuf::from("/Library/PrivilegedHelperTools"),
            RemnantKind::Data,
            true,
            false,
        ));
        if app_filtered {
            candidates.push((
                PathBuf::from("/Library/LaunchAgents"),
                RemnantKind::LaunchAgent,
                true,
                false,
            ));
            candidates.push((
                PathBuf::from("/Library/Application Support"),
                RemnantKind::Data,
                true,
                false,
            ));
            candidates.push((
                PathBuf::from("/Library/Caches"),
                RemnantKind::Cache,
                true,
                false,
            ));
            candidates.push((
                PathBuf::from("/Library/Logs"),
                RemnantKind::Log,
                true,
                false,
            ));
            candidates.push((
                PathBuf::from("/Library/Preferences"),
                RemnantKind::Config,
                true,
                false,
            ));
        }
    }

    candidates
}

pub(super) fn macos_orphan_candidates(paths: &StandardPaths) -> Vec<(PathBuf, RemnantKind, bool)> {
    let library = paths.home.join("Library");
    vec![
        (
            library.join("Application Support"),
            RemnantKind::Data,
            false,
        ),
        (library.join("Caches"), RemnantKind::Cache, false),
        (library.join("Preferences"), RemnantKind::Config, false),
        (library.join("Containers"), RemnantKind::Data, true),
        (
            library.join("LaunchAgents"),
            RemnantKind::LaunchAgent,
            false,
        ),
    ]
}

/// Parses `brew list --versions` / `brew list --cask --versions` output.
pub fn parse_brew_versions(output: &str) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(pkg) = parts.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = parts.last().map(str::to_string);
        apps.push(InstalledApp {
            name: pkg.to_string(),
            identifier: pkg.to_string(),
            version,
            install_path: None,
            estimated_size_bytes: None,
            installed_at: None,
            source: AppSource::Brew,
            icon_path: None,
        });
    }
    apps
}

pub(super) fn collect_macos_app_bundles(dir: &Path, out: &mut Vec<InstalledApp>) {
    collect_macos_app_bundles_depth(dir, 1, 2, out);
}

fn collect_macos_app_bundles_depth(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<InstalledApp>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("app") {
            if depth < max_depth
                && std::fs::symlink_metadata(&path)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                collect_macos_app_bundles_depth(&path, depth + 1, max_depth, out);
            }
            continue;
        }
        let plist_path = path.join("Contents").join("Info.plist");
        if let Some(content) = read_info_plist_as_xml(&plist_path)
            && let Some(mut app) = parse_macos_info_plist(&content, &path)
        {
            let plist_display = extract_plist_string(&content, "CFBundleDisplayName");
            if (plist_display.is_none()
                || plist_has_localized_display_name(&content, plist_display.as_deref()))
                && let Some(localized) = resolve_macos_localized_bundle_name(&path)
            {
                app.name = localized;
            }
            out.push(app);
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            let installed_at = path_install_timestamp(&path);
            let icon_path = resolve_macos_bundle_icon_path(None, &path);
            out.push(InstalledApp {
                name: stem.to_string(),
                identifier: stem.to_string(),
                version: None,
                install_path: Some(path),
                estimated_size_bytes: None,
                installed_at,
                source: AppSource::MacAppBundle,
                icon_path,
            });
        }
    }
}

fn read_info_plist_as_xml(path: &Path) -> Option<String> {
    if let Ok(text) = std::fs::read_to_string(path) {
        return Some(text);
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.starts_with(b"bplist") {
        #[cfg(target_os = "macos")]
        {
            let args = [
                std::ffi::OsStr::new("-convert"),
                std::ffi::OsStr::new("xml1"),
                std::ffi::OsStr::new("-o"),
                std::ffi::OsStr::new("-"),
                path.as_os_str(),
            ];
            let output = broomie_platform::run_command_bounded_os(
                "plutil",
                &args,
                &[],
                std::time::Duration::from_secs(3),
                2 * 1024 * 1024,
            )
            .ok()?;
            if output.status.success() {
                return String::from_utf8(output.stdout).ok();
            }
        }
        return None;
    }
    None
}

fn plist_has_localized_display_name(content: &str, plist_display: Option<&str>) -> bool {
    if let Some(val) = plist_display
        && (val == "CFBundleDisplayName" || (val.starts_with("$(") && val.ends_with(')')))
    {
        return true;
    }
    let key_tag = "<key>LSHasLocalizedDisplayName</key>";
    let Some(start) = content.find(key_tag) else {
        return false;
    };
    let rest = skip_plist_ws_and_comments(&content[start + key_tag.len()..]);
    rest.starts_with("<true/>") || rest.starts_with("<true />")
}

fn resolve_macos_localized_bundle_name(bundle_path: &Path) -> Option<String> {
    let resources_dir = bundle_path.join("Contents").join("Resources");
    if !resources_dir.is_dir() {
        return None;
    }

    const PREFERRED_LPROJ: &[&str] = &["en.lproj", "Base.lproj", "English.lproj"];
    for lproj in PREFERRED_LPROJ {
        let strings_path = resources_dir.join(lproj).join("InfoPlist.strings");
        if let Ok(bytes) = std::fs::read(&strings_path)
            && let Some(name) = parse_info_plist_strings_name(&bytes)
        {
            return Some(name);
        }
    }

    let Ok(entries) = std::fs::read_dir(&resources_dir) else {
        return None;
    };
    let mut other_lprojs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.extension().and_then(|ext| ext.to_str()) == Some("lproj")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !PREFERRED_LPROJ.contains(&n))
        })
        .collect();
    other_lprojs.sort();

    for lproj_dir in other_lprojs {
        let strings_path = lproj_dir.join("InfoPlist.strings");
        if let Ok(bytes) = std::fs::read(&strings_path)
            && let Some(name) = parse_info_plist_strings_name(&bytes)
        {
            return Some(name);
        }
    }

    None
}

/// Resolves the best-effort icon path inside a macOS `.app` bundle's `Contents/Resources/`
/// directory from XML `Info.plist` (`CFBundleIconFile`, `CFBundleIconName`, or `CFBundleIcons`
/// primary icon), with a lightweight `AppIcon.icns` / `app.icns` fallback.
pub fn resolve_macos_bundle_icon_path(
    info_plist_xml: Option<&str>,
    bundle_path: &Path,
) -> Option<PathBuf> {
    let resources_dir = bundle_path.join("Contents").join("Resources");
    if !resources_dir.is_dir() {
        return None;
    }

    let mut candidates: Vec<String> = Vec::with_capacity(5);
    if let Some(xml) = info_plist_xml {
        if let Some(icon_file) = extract_plist_string(xml, "CFBundleIconFile") {
            candidates.push(icon_file);
        }
        if let Some(icon_name) = extract_plist_string(xml, "CFBundleIconName")
            && !candidates.contains(&icon_name)
        {
            candidates.push(icon_name);
        }
        if let Some(primary) = extract_plist_primary_icon_file(xml)
            && !candidates.contains(&primary)
        {
            candidates.push(primary);
        }
    }
    for fallback in ["AppIcon", "app"] {
        if !candidates.iter().any(|c| c.eq_ignore_ascii_case(fallback)) {
            candidates.push(fallback.to_string());
        }
    }

    for candidate in &candidates {
        if let Some(found) = resolve_macos_resource_icon(&resources_dir, candidate) {
            return Some(found);
        }
    }
    None
}

fn resolve_macos_resource_icon(resources_dir: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let rel = Path::new(trimmed);
    if rel.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    }) {
        return None;
    }

    let ext_lower = rel
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(
        ext_lower.as_deref(),
        Some("icns" | "png" | "jpg" | "jpeg" | "webp" | "svg")
    ) {
        let exact = resources_dir.join(rel);
        return exact.is_file().then_some(exact);
    }

    for suffix in ["icns", "png"] {
        let with_ext = resources_dir.join(format!("{trimmed}.{suffix}"));
        if with_ext.is_file() {
            return Some(with_ext);
        }
    }

    let exact = resources_dir.join(rel);
    exact.is_file().then_some(exact)
}

fn extract_plist_primary_icon_file(content: &str) -> Option<String> {
    let primary_tag = "<key>CFBundlePrimaryIcon</key>";
    let start = content.find(primary_tag)? + primary_tag.len();
    let rest = &content[start..];
    let scope_end = rest.find("</dict>").unwrap_or(rest.len());
    let dict = &rest[..scope_end];

    if let Some(name) = extract_plist_string(dict, "CFBundleIconName") {
        return Some(name);
    }
    let files_tag = "<key>CFBundleIconFiles</key>";
    let files_start = dict.find(files_tag)? + files_tag.len();
    let after_key = skip_plist_ws_and_comments(&dict[files_start..]);
    let arr_body = after_key.strip_prefix("<array>")?;
    let arr_end = arr_body.find("</array>")?;
    let arr = &arr_body[..arr_end];
    let str_open = arr.find("<string>")? + "<string>".len();
    let str_close = arr[str_open..].find("</string>")?;
    let val = arr[str_open..str_open + str_close].trim();
    (!val.is_empty()).then(|| val.to_string())
}

/// Parses a macOS XML `Info.plist` into an [`InstalledApp`].
pub fn parse_macos_info_plist(content: &str, bundle_path: &Path) -> Option<InstalledApp> {
    let bundle_name = extract_plist_string(content, "CFBundleDisplayName")
        .or_else(|| extract_plist_string(content, "CFBundleName"))
        .or_else(|| {
            bundle_path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
        })?;
    let identifier =
        extract_plist_string(content, "CFBundleIdentifier").unwrap_or_else(|| bundle_name.clone());
    let version = extract_plist_string(content, "CFBundleShortVersionString")
        .or_else(|| extract_plist_string(content, "CFBundleVersion"));
    let icon_path = resolve_macos_bundle_icon_path(Some(content), bundle_path);

    Some(InstalledApp {
        name: bundle_name,
        identifier,
        version,
        install_path: Some(bundle_path.to_path_buf()),
        estimated_size_bytes: None,
        installed_at: path_install_timestamp(bundle_path),
        source: AppSource::MacAppBundle,
        icon_path,
    })
}

fn unescape_plist_xml(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

pub(crate) fn extract_plist_string(content: &str, key: &str) -> Option<String> {
    let key_tag = format!("<key>{key}</key>");
    let first_dict = content.find("<dict");
    let first_key = content.find("<key>");
    let target_depth: usize = match (first_dict, first_key) {
        (Some(d), Some(k)) if d < k => 1,
        (Some(_), None) => 1,
        _ => 0,
    };

    let mut depth = 0usize;
    let mut pos = 0usize;
    let bytes = content.as_bytes();
    while pos < bytes.len() {
        let Some(lt_rel) = content[pos..].find('<') else {
            break;
        };
        let tag_start = pos + lt_rel;
        if content[tag_start..].starts_with("<!--") {
            let Some(comment_end) = content[tag_start + 4..].find("-->") else {
                break;
            };
            pos = tag_start + 4 + comment_end + 3;
            continue;
        }
        let Some(gt_rel) = content[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + gt_rel + 1;
        let tag = &content[tag_start..tag_end];

        if (tag == "<dict>" || tag.starts_with("<dict ")) && !tag.ends_with("/>") {
            depth += 1;
        } else if tag == "</dict>" {
            depth = depth.saturating_sub(1);
        } else if depth == target_depth
            && tag == "<key>"
            && content[tag_start..].starts_with(&key_tag)
        {
            let rest = skip_plist_ws_and_comments(&content[tag_start + key_tag.len()..]);
            if let Some(after_open) = rest.strip_prefix("<string>")
                && let Some(str_close) = after_open.find("</string>")
            {
                let val = unescape_plist_xml(after_open[..str_close].trim());
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
            return None;
        }

        pos = tag_end;
    }
    None
}

pub(crate) fn skip_plist_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(after_comment) = s.strip_prefix("<!--")
            && let Some(end) = after_comment.find("-->")
        {
            s = &after_comment[end + 3..];
            continue;
        }
        return s;
    }
}

fn decode_plist_strings_bytes(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }

    // Heuristic for BOM-less UTF-16 `.strings` files containing alternating NUL bytes.
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let even_zeros = bytes.iter().step_by(2).filter(|&&b| b == 0).count();
        let odd_zeros = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let pairs = bytes.len() / 2;
        if odd_zeros > pairs / 3 && even_zeros == 0 {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
        if even_zeros > pairs / 3 && odd_zeros == 0 {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
    }

    String::from_utf8_lossy(bytes).into_owned()
}

fn parse_strings_quoted_or_bare(chars: &[char], idx: &mut usize) -> Option<String> {
    while *idx < chars.len() && chars[*idx].is_whitespace() {
        *idx += 1;
    }
    if *idx >= chars.len() {
        return None;
    }

    if chars[*idx] == '"' {
        *idx += 1;
        let mut out = String::new();
        while *idx < chars.len() {
            let c = chars[*idx];
            *idx += 1;
            if c == '"' {
                return Some(out);
            }
            if c == '\\' && *idx < chars.len() {
                let esc = chars[*idx];
                *idx += 1;
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'u' | 'U' => {
                        let hex: String = chars[*idx..].iter().take(4).collect();
                        if hex.len() == 4
                            && hex.chars().all(|h| h.is_ascii_hexdigit())
                            && let Ok(code) = u32::from_str_radix(&hex, 16)
                            && let Some(ch) = char::from_u32(code)
                        {
                            out.push(ch);
                            *idx += 4;
                            continue;
                        }
                        out.push(esc);
                    }
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        Some(out)
    } else {
        let start = *idx;
        while *idx < chars.len()
            && !chars[*idx].is_whitespace()
            && chars[*idx] != '='
            && chars[*idx] != ';'
        {
            *idx += 1;
        }
        let s: String = chars[start..*idx].iter().collect();
        if s.is_empty() { None } else { Some(s) }
    }
}

fn skip_strings_ws_and_comments(chars: &[char], idx: &mut usize) {
    while *idx < chars.len() {
        if chars[*idx].is_whitespace() {
            *idx += 1;
            continue;
        }
        if *idx + 1 < chars.len() && chars[*idx] == '/' && chars[*idx + 1] == '*' {
            *idx += 2;
            while *idx + 1 < chars.len() && !(chars[*idx] == '*' && chars[*idx + 1] == '/') {
                *idx += 1;
            }
            *idx = (*idx + 2).min(chars.len());
            continue;
        }
        if *idx + 1 < chars.len() && chars[*idx] == '/' && chars[*idx + 1] == '/' {
            *idx += 2;
            while *idx < chars.len() && chars[*idx] != '\n' {
                *idx += 1;
            }
            continue;
        }
        break;
    }
}

/// Extracts the localized application name (`CFBundleDisplayName` or `CFBundleName`) from
/// a macOS `InfoPlist.strings` file in UTF-8 or UTF-16LE/BE (with or without BOM).
pub fn parse_info_plist_strings_name(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let text = decode_plist_strings_bytes(bytes);
    let chars: Vec<char> = text.chars().collect();
    let mut idx = 0usize;

    let mut display_name: Option<String> = None;
    let mut bundle_name: Option<String> = None;

    while idx < chars.len() {
        skip_strings_ws_and_comments(&chars, &mut idx);
        if idx >= chars.len() {
            break;
        }
        let Some(key) = parse_strings_quoted_or_bare(&chars, &mut idx) else {
            idx += 1;
            continue;
        };
        skip_strings_ws_and_comments(&chars, &mut idx);
        if idx < chars.len() && chars[idx] == '=' {
            idx += 1;
            skip_strings_ws_and_comments(&chars, &mut idx);
            if let Some(val) = parse_strings_quoted_or_bare(&chars, &mut idx) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    if key == "CFBundleDisplayName" && display_name.is_none() {
                        display_name = Some(trimmed.to_string());
                    } else if key == "CFBundleName" && bundle_name.is_none() {
                        bundle_name = Some(trimmed.to_string());
                    }
                }
            }
        }
        while idx < chars.len() && chars[idx] != ';' && chars[idx] != '\n' {
            idx += 1;
        }
        if idx < chars.len() {
            idx += 1;
        }
    }

    display_name
        .or(bundle_name)
        .or_else(|| extract_plist_string(&text, "CFBundleDisplayName"))
        .or_else(|| extract_plist_string(&text, "CFBundleName"))
}

/// Parses `lsbom -f -s` output into absolute filesystem paths, bounded to `max_entries`.
pub fn parse_lsbom_paths(output: &str, max_entries: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for raw in output.lines() {
        if out.len() >= max_entries {
            break;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == "./" {
            continue;
        }
        let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
        let rel = rel.strip_prefix('/').unwrap_or(rel);
        if rel.is_empty()
            || rel
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            continue;
        }
        out.push(PathBuf::from("/").join(rel));
    }
    out
}

#[cfg(target_os = "macos")]
fn run_lsbom_bounded(bom_path: &Path) -> Option<String> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    const MAX_BOM_BYTES: u64 = 512 * 1024;
    const BOM_TIMEOUT: Duration = Duration::from_secs(2);

    let mut child = Command::new("lsbom")
        .args(["-f", "-s"])
        .arg(bom_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let stdout = child.stdout.take()?;
    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Err(err) = stdout.take(MAX_BOM_BYTES).read_to_end(&mut buf) {
            tracing::debug!(error = %err, "failed reading lsbom stdout");
        }
        buf
    });

    let deadline = Instant::now() + BOM_TIMEOUT;
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_status)) => break true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    if let Err(err) = child.kill() {
                        tracing::debug!(error = %err, "failed killing timed-out lsbom process");
                    }
                    if let Err(err) = child.wait() {
                        tracing::debug!(error = %err, "failed reaping timed-out lsbom process");
                    }
                    break false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if let Err(err) = child.kill() {
                    tracing::debug!(error = %err, "failed killing errored lsbom process");
                }
                if let Err(err) = child.wait() {
                    tracing::debug!(error = %err, "failed reaping errored lsbom process");
                }
                break false;
            }
        }
    };

    if !exited {
        if reader_handle.join().is_err() {
            tracing::debug!("lsbom reader thread panicked after cancellation");
        }
        return None;
    }

    let bytes = reader_handle.join().ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(target_os = "macos")]
fn is_safe_bom_remnant_path(path: &Path) -> bool {
    const ALLOWED_PREFIXES: &[&str] = &[
        "/Library/Application Support/",
        "/Library/Caches/",
        "/Library/Logs/",
        "/Library/Preferences/",
        "/Library/LaunchAgents/",
        "/Library/LaunchDaemons/",
        "/Library/PrivilegedHelperTools/",
    ];
    let Some(prefix) = ALLOWED_PREFIXES.iter().find(|p| path.starts_with(p)) else {
        return false;
    };
    let Ok(rel) = path.strip_prefix(prefix) else {
        return false;
    };
    // Only capture immediate child under the allowed directory (depth 1), never nested sub-files
    // or the root container itself.
    rel.components().count() == 1
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub(super) fn collect_macos_bom_remnants(
    paths: &StandardPaths,
    installed_index: &InstalledAppIndex,
    sibling_ctx: Option<&TargetSiblingContext>,
    app_filter: Option<&str>,
    filter_norm: Option<&str>,
    filter_raw: Option<&str>,
    visited_paths: &mut HashSet<PathBuf>,
    remnants: &mut Vec<AppRemnant>,
) {
    if !is_real_home(&paths.home) {
        return;
    }
    let receipts_dir = Path::new("/private/var/db/receipts");
    let Ok(entries) = std::fs::read_dir(receipts_dir) else {
        return;
    };

    let mut bom_paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("bom")
                && std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink())
        })
        .collect();
    bom_paths.sort();

    let mut scanned_boms = 0usize;
    for bom_path in bom_paths {
        if scanned_boms >= 512 {
            break;
        }
        let Some(stem) = bom_path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.to_ascii_lowercase().starts_with("com.apple.") || is_system_or_self_entry(stem) {
            continue;
        }

        if let (Some(raw_filter), Some(fnorm), Some(fraw)) = (app_filter, filter_norm, filter_raw) {
            let matches_filter = if raw_filter.contains('.') {
                matches_bundle_id_dot_boundary(stem, raw_filter)
            } else {
                matches_app_filter(stem, fraw, fnorm)
            };
            if !matches_filter {
                continue;
            }
            if sibling_ctx.is_some_and(|ctx| is_protected_by_installed_sibling(stem, true, ctx)) {
                continue;
            }
        } else if installed_index.matches_dot_boundary_or_token(stem) {
            continue;
        }

        scanned_boms += 1;
        let Some(lsbom_out) = run_lsbom_bounded(&bom_path) else {
            continue;
        };
        for target_path in parse_lsbom_paths(&lsbom_out, 2000) {
            if !is_safe_bom_remnant_path(&target_path)
                || !std::fs::symlink_metadata(&target_path)
                    .is_ok_and(|m| !m.file_type().is_symlink())
            {
                continue;
            }
            if !visited_paths.insert(target_path.clone()) {
                continue;
            }
            let Some(raw_name) = target_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if is_system_or_self_entry(raw_name) {
                continue;
            }
            if sibling_ctx
                .is_some_and(|ctx| is_protected_by_installed_sibling(raw_name, false, ctx))
            {
                continue;
            }
            let kind = if target_path.starts_with("/Library/LaunchAgents")
                || target_path.starts_with("/Library/LaunchDaemons")
            {
                RemnantKind::LaunchAgent
            } else if target_path.starts_with("/Library/Caches") {
                RemnantKind::Cache
            } else if target_path.starts_with("/Library/Logs") {
                RemnantKind::Log
            } else if target_path.starts_with("/Library/Preferences") {
                RemnantKind::Config
            } else {
                RemnantKind::Data
            };
            let size_bytes = entry_size_bytes(&target_path);
            let base_name = strip_bundle_entry_suffix(raw_name);
            let app_name = if is_system_scoped_path(&target_path) {
                format!("[system] {base_name}")
            } else {
                base_name.to_string()
            };
            remnants.push(AppRemnant {
                app_name,
                path: target_path,
                size_bytes,
                kind,
            });
        }
    }
}
