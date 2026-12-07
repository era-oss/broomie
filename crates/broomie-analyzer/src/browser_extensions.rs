use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_EXTENSIONS_JSON_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PLIST_BYTES: u64 = 2 * 1024 * 1024;

const HIGH_RISK_PERMISSIONS: &[&str] = &[
    "<all_urls>",
    "*://*/*",
    "http://*/*",
    "https://*/*",
    "webRequest",
    "webRequestBlocking",
    "cookies",
    "debugger",
    "nativeMessaging",
    "tabs",
    "history",
    "proxy",
];

/// Metadata and permission risk assessment for an installed browser extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserExtensionInfo {
    /// Browser name (e.g. `"Chrome"`, `"Edge"`, `"Brave"`, `"Firefox"`, `"Zen"`, `"Safari"`).
    pub browser: String,
    /// Browser profile directory name (e.g. `"Default"`, `"Profile 1"`, `"default-release"`).
    pub profile: String,
    /// Extension identifier (Chromium store ID, Firefox add-on ID, or Safari `.appex` bundle ID).
    pub id: String,
    /// Resolved human-readable extension name.
    pub name: String,
    /// Extension version string.
    pub version: String,
    /// Optional resolved description.
    pub description: Option<String>,
    /// Filesystem path to the extension directory or XPI package.
    pub path: PathBuf,
    /// Requested API permissions.
    pub permissions: Vec<String>,
    /// Requested host match patterns (`host_permissions` / `origins`).
    pub host_permissions: Vec<String>,
    /// High-risk permissions/host patterns detected on this extension.
    pub risk_flags: Vec<String>,
    /// Total on-disk size in bytes (symlinks and cloud placeholders excluded).
    pub size_bytes: u64,
    /// Whether the extension is enabled, if determinable from browser profile state.
    pub enabled: Option<bool>,
}

fn read_bounded_bytes(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    if broomie_platform::is_cloud_placeholder_metadata(&meta) {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    Some(buf)
}

fn read_bounded_json(path: &Path, max_bytes: u64) -> Option<Value> {
    let bytes = read_bounded_bytes(path, max_bytes)?;
    serde_json::from_slice(&bytes).ok()
}

fn entry_size_bytes_safe(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() || broomie_platform::is_cloud_placeholder_metadata(&meta) {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total: u64 = 0;
    for entry in WalkDir::new(path)
        .parallelism(jwalk::Parallelism::Serial)
        .skip_hidden(false)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if entry.file_type().is_file()
            && let Ok(m) = entry.metadata()
            && !broomie_platform::is_cloud_placeholder_metadata(&m)
        {
            total = total.saturating_add(m.len());
        }
    }
    total
}

fn compute_risk_flags(permissions: &[String], host_permissions: &[String]) -> Vec<String> {
    let mut flags = Vec::new();
    let mut seen = HashSet::new();

    for perm in permissions.iter().chain(host_permissions.iter()) {
        let trimmed = perm.trim();
        for &risk in HIGH_RISK_PERMISSIONS {
            if trimmed == risk && seen.insert(risk) {
                flags.push(risk.to_string());
            }
        }
    }
    flags
}

fn parse_version_tuple(v: &str) -> Vec<u64> {
    v.split(['.', '-', '_'])
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

fn compare_versions_desc(a: &str, b: &str) -> std::cmp::Ordering {
    let va = parse_version_tuple(a);
    let vb = parse_version_tuple(b);
    vb.cmp(&va).then_with(|| b.cmp(a))
}

fn resolve_chromium_i18n_message(
    ext_dir: &Path,
    raw: &str,
    default_locale: Option<&str>,
) -> String {
    let trimmed = raw.trim();
    let Some(inner) = trimmed
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
    else {
        return raw.to_string();
    };
    if inner.is_empty() {
        return raw.to_string();
    }
    let target_key = inner.to_ascii_lowercase();

    let locales_dir = ext_dir.join("_locales");
    if !locales_dir.is_dir() {
        return raw.to_string();
    }

    let mut locale_candidates: Vec<String> = Vec::new();
    if let Some(def) = default_locale
        && !def.trim().is_empty()
    {
        locale_candidates.push(def.trim().to_string());
    }
    for fallback in ["en", "en_US", "en_GB"] {
        if !locale_candidates
            .iter()
            .any(|l| l.eq_ignore_ascii_case(fallback))
        {
            locale_candidates.push(fallback.to_string());
        }
    }
    if let Ok(rd) = fs::read_dir(&locales_dir) {
        let mut extra: Vec<String> = rd
            .flatten()
            .filter_map(|e| {
                e.path()
                    .is_dir()
                    .then(|| e.file_name().to_string_lossy().into_owned())
            })
            .filter(|name| !locale_candidates.iter().any(|l| l == name))
            .collect();
        extra.sort();
        locale_candidates.extend(extra);
    }

    for loc in locale_candidates {
        let loc_path = Path::new(&loc);
        let mut comps = loc_path.components();
        if !matches!(comps.next(), Some(std::path::Component::Normal(_))) || comps.next().is_some()
        {
            continue;
        }
        let msg_path = locales_dir.join(loc_path).join("messages.json");
        let Some(Value::Object(map)) = read_bounded_json(&msg_path, MAX_MANIFEST_BYTES) else {
            continue;
        };
        for (k, v) in map {
            if k.to_ascii_lowercase() == target_key
                && let Some(msg) = v.get("message").and_then(Value::as_str)
                && !msg.trim().is_empty()
            {
                return msg.to_string();
            }
        }
    }

    raw.to_string()
}

fn read_chromium_enabled_map(profile_dir: &Path) -> HashMap<String, bool> {
    let mut enabled_map = HashMap::new();
    let prefs_path = profile_dir.join("Preferences");
    let Some(Value::Object(root)) = read_bounded_json(&prefs_path, MAX_EXTENSIONS_JSON_BYTES)
    else {
        return enabled_map;
    };
    let Some(settings) = root
        .get("extensions")
        .and_then(|e| e.get("settings"))
        .and_then(Value::as_object)
    else {
        return enabled_map;
    };
    for (ext_id, entry) in settings {
        if let Some(state) = entry.get("state").and_then(Value::as_u64) {
            enabled_map.insert(ext_id.clone(), state == 1);
        }
    }
    enabled_map
}

fn json_string_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn scan_chromium_profile(
    browser: &str,
    profile_name: &str,
    profile_dir: &Path,
    out: &mut Vec<BrowserExtensionInfo>,
) {
    let extensions_dir = profile_dir.join("Extensions");
    if !extensions_dir.is_dir() {
        return;
    }
    let Ok(ext_entries) = fs::read_dir(&extensions_dir) else {
        return;
    };
    let enabled_map = read_chromium_enabled_map(profile_dir);

    for ext_entry in ext_entries.flatten() {
        let ext_root = ext_entry.path();
        if !ext_root.is_dir() {
            continue;
        }
        let Some(ext_id) = ext_root.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if ext_id.starts_with('.') || ext_id.eq_ignore_ascii_case("Temp") {
            continue;
        }

        let Ok(ver_entries) = fs::read_dir(&ext_root) else {
            continue;
        };
        let mut versions: Vec<(String, PathBuf)> = ver_entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if !p.is_dir() {
                    return None;
                }
                let ver_name = p.file_name()?.to_str()?.to_string();
                if ver_name.starts_with('.') || !p.join("manifest.json").is_file() {
                    return None;
                }
                Some((ver_name, p))
            })
            .collect();
        if versions.is_empty() {
            continue;
        }
        versions.sort_by(|a, b| compare_versions_desc(&a.0, &b.0));
        let (ver_dir_name, ver_path) = versions.remove(0);

        let manifest_path = ver_path.join("manifest.json");
        let Some(manifest) = read_bounded_json(&manifest_path, MAX_MANIFEST_BYTES) else {
            continue;
        };
        let default_locale = manifest.get("default_locale").and_then(Value::as_str);

        let raw_name = manifest
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(ext_id);
        let name = resolve_chromium_i18n_message(&ver_path, raw_name, default_locale);

        let description = manifest
            .get("description")
            .and_then(Value::as_str)
            .map(|d| resolve_chromium_i18n_message(&ver_path, d, default_locale))
            .filter(|d| !d.trim().is_empty());

        let version = manifest
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or(ver_dir_name);

        let permissions = json_string_array(manifest.get("permissions"));
        let host_permissions = json_string_array(manifest.get("host_permissions"));
        let risk_flags = compute_risk_flags(&permissions, &host_permissions);
        let size_bytes = entry_size_bytes_safe(&ver_path);
        let enabled = enabled_map.get(ext_id).copied();

        out.push(BrowserExtensionInfo {
            browser: browser.to_string(),
            profile: profile_name.to_string(),
            id: ext_id.to_string(),
            name,
            version,
            description,
            path: ver_path,
            permissions,
            host_permissions,
            risk_flags,
            size_bytes,
            enabled,
        });
    }
}

fn scan_chromium_root(browser: &str, root: &Path, out: &mut Vec<BrowserExtensionInfo>) {
    if !root.is_dir() {
        return;
    }

    // Some browsers (e.g. Opera Stable) place `Extensions/` directly under the root directory.
    if root.join("Extensions").is_dir() {
        let profile_name = root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Default");
        scan_chromium_profile(browser, profile_name, root, out);
    }

    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let sub = entry.path();
        if !sub.is_dir() || !sub.join("Extensions").is_dir() {
            continue;
        }
        let Some(profile_name) = sub.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if profile_name.starts_with('.') {
            continue;
        }
        scan_chromium_profile(browser, profile_name, &sub, out);
    }
}

fn scan_gecko_profiles_root(
    browser: &str,
    profiles_root: &Path,
    out: &mut Vec<BrowserExtensionInfo>,
) {
    if !profiles_root.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(profiles_root) else {
        return;
    };
    for entry in entries.flatten() {
        let profile_dir = entry.path();
        if !profile_dir.is_dir() {
            continue;
        }
        let ext_json_path = profile_dir.join("extensions.json");
        if !ext_json_path.is_file() {
            continue;
        }
        let Some(profile_name) = profile_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(doc) = read_bounded_json(&ext_json_path, MAX_EXTENSIONS_JSON_BYTES) else {
            continue;
        };
        let Some(addons) = doc.get("addons").and_then(Value::as_array) else {
            continue;
        };

        for addon in addons {
            let location = addon
                .get("location")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if matches!(location, "app-builtin" | "app-system-defaults") {
                continue;
            }
            let Some(id) = addon.get("id").and_then(Value::as_str) else {
                continue;
            };
            let version = addon
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let default_locale = addon.get("defaultLocale");
            let name = default_locale
                .and_then(|dl| dl.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(id)
                .to_string();
            let description = default_locale
                .and_then(|dl| dl.get("description"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);

            let user_perms = addon.get("userPermissions");
            let mut permissions = json_string_array(user_perms.and_then(|u| u.get("permissions")));
            for opt in json_string_array(addon.get("optionalPermissions")) {
                if !permissions.contains(&opt) {
                    permissions.push(opt);
                }
            }
            let host_permissions = json_string_array(user_perms.and_then(|u| u.get("origins")));
            let risk_flags = compute_risk_flags(&permissions, &host_permissions);

            let ext_path = addon
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| profile_dir.join("extensions").join(format!("{id}.xpi")));
            let size_bytes = entry_size_bytes_safe(&ext_path);
            let enabled = addon.get("active").and_then(Value::as_bool);

            out.push(BrowserExtensionInfo {
                browser: browser.to_string(),
                profile: profile_name.to_string(),
                id: id.to_string(),
                name,
                version,
                description,
                path: ext_path,
                permissions,
                host_permissions,
                risk_flags,
                size_bytes,
                enabled,
            });
        }
    }
}

fn read_plist_xml_text(plist_path: &Path) -> Option<String> {
    let bytes = read_bounded_bytes(plist_path, MAX_PLIST_BYTES)?;
    if bytes.starts_with(b"bplist") {
        #[cfg(target_os = "macos")]
        {
            let args = [
                std::ffi::OsStr::new("-convert"),
                std::ffi::OsStr::new("xml1"),
                std::ffi::OsStr::new("-o"),
                std::ffi::OsStr::new("-"),
                std::ffi::OsStr::new("--"),
                plist_path.as_os_str(),
            ];
            let output = broomie_platform::run_command_bounded_os(
                "plutil",
                &args,
                &[],
                std::time::Duration::from_secs(3),
                usize::try_from(MAX_PLIST_BYTES).unwrap_or(2 * 1024 * 1024),
            )
            .ok()?;
            if output.status.success() {
                return Some(String::from_utf8_lossy(&output.stdout).into_owned());
            }
        }
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn extract_plist_string_value(xml: &str, key_name: &str) -> Option<String> {
    crate::uninstaller::extract_plist_string(xml, key_name)
}

fn extract_plist_dict_section<'a>(xml: &'a str, key_name: &str) -> Option<&'a str> {
    let key_tag = format!("<key>{key_name}</key>");
    let first_dict = xml.find("<dict");
    let first_key = xml.find("<key>");
    let target_depth: usize = match (first_dict, first_key) {
        (Some(d), Some(k)) if d < k => 1,
        (Some(_), None) => 1,
        _ => 0,
    };
    let mut depth = 0usize;
    let mut pos = 0usize;
    while pos < xml.len() {
        let lt_rel = xml[pos..].find('<')?;
        let tag_start = pos + lt_rel;
        if xml[tag_start..].starts_with("<!--") {
            let comment_end = xml[tag_start + 4..].find("-->")?;
            pos = tag_start + 4 + comment_end + 3;
            continue;
        }
        let gt_rel = xml[tag_start..].find('>')?;
        let tag_end = tag_start + gt_rel + 1;
        let tag = &xml[tag_start..tag_end];
        if (tag == "<dict>" || tag.starts_with("<dict ")) && !tag.ends_with("/>") {
            depth += 1;
        } else if tag == "</dict>" {
            depth = depth.saturating_sub(1);
        } else if depth == target_depth && tag == "<key>" && xml[tag_start..].starts_with(&key_tag)
        {
            let rest =
                crate::uninstaller::skip_plist_ws_and_comments(&xml[tag_start + key_tag.len()..]);
            if !rest.starts_with("<dict") {
                return None;
            }
            let dict_offset = xml.len() - rest.len();
            let first_gt = xml[dict_offset..].find('>')?;
            let open_tag = &xml[dict_offset..dict_offset + first_gt + 1];
            if open_tag.ends_with("/>") {
                return None;
            }
            let mut sub_depth = 1usize;
            let mut sub_pos = dict_offset + first_gt + 1;
            while sub_pos < xml.len() {
                let slt = xml[sub_pos..].find('<')?;
                let sstart = sub_pos + slt;
                if xml[sstart..].starts_with("<!--") {
                    let cend = xml[sstart + 4..].find("-->")?;
                    sub_pos = sstart + 4 + cend + 3;
                    continue;
                }
                let sgt = xml[sstart..].find('>')?;
                let send = sstart + sgt + 1;
                let stag = &xml[sstart..send];
                if (stag == "<dict>" || stag.starts_with("<dict ")) && !stag.ends_with("/>") {
                    sub_depth += 1;
                } else if stag == "</dict>" {
                    sub_depth -= 1;
                    if sub_depth == 0 {
                        return Some(&xml[dict_offset..send]);
                    }
                }
                sub_pos = send;
            }
            return None;
        }
        pos = tag_end;
    }
    None
}

fn scan_safari_extensions_dir(apps_dir: &Path, out: &mut Vec<BrowserExtensionInfo>) {
    if !apps_dir.is_dir() {
        return;
    }
    let Ok(app_entries) = fs::read_dir(apps_dir) else {
        return;
    };
    for app_entry in app_entries.flatten() {
        let app_path = app_entry.path();
        if app_path.extension().and_then(|e| e.to_str()) != Some("app") {
            continue;
        }
        let plugins_dir = app_path.join("Contents/PlugIns");
        if !plugins_dir.is_dir() {
            continue;
        }
        let Ok(plugin_entries) = fs::read_dir(&plugins_dir) else {
            continue;
        };
        for plugin_entry in plugin_entries.flatten() {
            let appex_path = plugin_entry.path();
            if appex_path.extension().and_then(|e| e.to_str()) != Some("appex") {
                continue;
            }
            let plist_path = appex_path.join("Contents/Info.plist");
            let Some(xml) = read_plist_xml_text(&plist_path) else {
                continue;
            };
            let Some(ext_point) = extract_plist_dict_section(&xml, "NSExtension")
                .and_then(|sub| extract_plist_string_value(sub, "NSExtensionPointIdentifier"))
                .or_else(|| extract_plist_string_value(&xml, "NSExtensionPointIdentifier"))
            else {
                continue;
            };
            if ext_point != "com.apple.Safari.web-extension"
                && ext_point != "com.apple.Safari.extension"
            {
                continue;
            }

            let id = extract_plist_string_value(&xml, "CFBundleIdentifier").unwrap_or_else(|| {
                appex_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("safari-extension")
                    .to_string()
            });
            let name = extract_plist_string_value(&xml, "CFBundleDisplayName")
                .or_else(|| extract_plist_string_value(&xml, "CFBundleName"))
                .unwrap_or_else(|| id.clone());
            let version = extract_plist_string_value(&xml, "CFBundleShortVersionString")
                .or_else(|| extract_plist_string_value(&xml, "CFBundleVersion"))
                .unwrap_or_default();
            let description = extract_plist_string_value(&xml, "NSHumanReadableDescription");

            let mut permissions = Vec::new();
            let mut host_permissions = Vec::new();
            let web_manifest = appex_path.join("Contents/Resources/manifest.json");
            if let Some(manifest) = read_bounded_json(&web_manifest, MAX_MANIFEST_BYTES) {
                permissions = json_string_array(manifest.get("permissions"));
                host_permissions = json_string_array(manifest.get("host_permissions"));
            } else if let Some(level) = extract_plist_dict_section(&xml, "Permissions")
                .and_then(|p| extract_plist_dict_section(p, "Website Access"))
                .and_then(|wa| extract_plist_string_value(wa, "Level"))
                .or_else(|| extract_plist_string_value(&xml, "Level"))
                && level.eq_ignore_ascii_case("All")
            {
                host_permissions.push("<all_urls>".to_string());
            }

            let risk_flags = compute_risk_flags(&permissions, &host_permissions);
            let size_bytes = entry_size_bytes_safe(&appex_path);
            let profile = app_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Safari")
                .to_string();

            out.push(BrowserExtensionInfo {
                browser: "Safari".to_string(),
                profile,
                id,
                name,
                version,
                description,
                path: appex_path,
                permissions,
                host_permissions,
                risk_flags,
                size_bytes,
                enabled: None,
            });
        }
    }
}

fn is_real_home(home: &Path) -> bool {
    broomie_platform::is_real_home_dir(home)
}

/// Discovers installed browser extensions across Chromium-family browsers (Chrome, Edge, Brave,
/// Chromium, Arc, Vivaldi, Opera), Gecko browsers (Firefox, Zen, LibreWolf), and macOS Safari
/// Web Extensions (`.appex`).
#[must_use]
pub fn list_browser_extensions(paths: &StandardPaths) -> Vec<BrowserExtensionInfo> {
    let mut extensions = Vec::new();
    let home = &paths.home;

    let mut chromium_roots: Vec<(&str, PathBuf)> = vec![
        // Linux
        ("Chrome", home.join(".config/google-chrome")),
        ("Edge", home.join(".config/microsoft-edge")),
        ("Brave", home.join(".config/BraveSoftware/Brave-Browser")),
        ("Chromium", home.join(".config/chromium")),
        ("Vivaldi", home.join(".config/vivaldi")),
        ("Opera", home.join(".config/opera")),
        // macOS
        (
            "Chrome",
            home.join("Library/Application Support/Google/Chrome"),
        ),
        (
            "Edge",
            home.join("Library/Application Support/Microsoft Edge"),
        ),
        (
            "Brave",
            home.join("Library/Application Support/BraveSoftware/Brave-Browser"),
        ),
        (
            "Chromium",
            home.join("Library/Application Support/Chromium"),
        ),
        (
            "Arc",
            home.join("Library/Application Support/Arc/User Data"),
        ),
        ("Vivaldi", home.join("Library/Application Support/Vivaldi")),
        (
            "Opera",
            home.join("Library/Application Support/com.operasoftware.Opera"),
        ),
        // Windows
        ("Chrome", home.join("AppData/Local/Google/Chrome/User Data")),
        ("Edge", home.join("AppData/Local/Microsoft/Edge/User Data")),
        (
            "Brave",
            home.join("AppData/Local/BraveSoftware/Brave-Browser/User Data"),
        ),
        ("Chromium", home.join("AppData/Local/Chromium/User Data")),
        ("Arc", home.join("AppData/Local/Arc/User Data")),
        ("Vivaldi", home.join("AppData/Local/Vivaldi/User Data")),
        (
            "Opera",
            home.join("AppData/Roaming/Opera Software/Opera Stable"),
        ),
    ];

    if is_real_home(home)
        && let Some(xdg_cfg) = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    {
        chromium_roots.extend([
            ("Chrome", xdg_cfg.join("google-chrome")),
            ("Edge", xdg_cfg.join("microsoft-edge")),
            ("Brave", xdg_cfg.join("BraveSoftware/Brave-Browser")),
            ("Chromium", xdg_cfg.join("chromium")),
            ("Vivaldi", xdg_cfg.join("vivaldi")),
            ("Opera", xdg_cfg.join("opera")),
        ]);
    }

    let packages_dir = home.join("AppData/Local/Packages");
    if let Ok(rd) = fs::read_dir(&packages_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("TheBrowserCompany.Arc_"))
            {
                chromium_roots.push(("Arc", p.join("LocalCache/Local/Arc/User Data")));
            }
        }
    }

    let mut visited_roots = HashSet::new();
    for (browser, root) in chromium_roots {
        if visited_roots.insert(root.clone()) {
            scan_chromium_root(browser, &root, &mut extensions);
        }
    }

    let gecko_roots: Vec<(&str, PathBuf)> = vec![
        // Linux
        ("Firefox", home.join(".mozilla/firefox")),
        ("Zen", home.join(".zen")),
        ("LibreWolf", home.join(".librewolf")),
        // macOS
        (
            "Firefox",
            home.join("Library/Application Support/Firefox/Profiles"),
        ),
        ("Zen", home.join("Library/Application Support/zen/Profiles")),
        (
            "LibreWolf",
            home.join("Library/Application Support/LibreWolf/Profiles"),
        ),
        // Windows
        (
            "Firefox",
            home.join("AppData/Roaming/Mozilla/Firefox/Profiles"),
        ),
        ("Zen", home.join("AppData/Roaming/zen/Profiles")),
        ("LibreWolf", home.join("AppData/Roaming/LibreWolf/Profiles")),
    ];
    for (browser, root) in gecko_roots {
        if visited_roots.insert(root.clone()) {
            scan_gecko_profiles_root(browser, &root, &mut extensions);
        }
    }

    // Safari (macOS `.appex` Web Extensions)
    scan_safari_extensions_dir(&home.join("Applications"), &mut extensions);
    if cfg!(target_os = "macos") && is_real_home(home) {
        scan_safari_extensions_dir(Path::new("/Applications"), &mut extensions);
    }

    extensions.sort_by(|a, b| {
        a.browser
            .cmp(&b.browser)
            .then_with(|| a.profile.cmp(&b.profile))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.id.cmp(&b.id))
    });
    extensions
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn browser_extensions_blocks_i18n_traversal_and_nested_plist_dict_leak() {
        let tmp = tempdir().unwrap();
        let ext_dir = tmp.path().join("ext");
        fs::create_dir_all(ext_dir.join("_locales/en")).unwrap();
        fs::write(
            ext_dir.join("messages.json"),
            r#"{"appName":{"message":"ESCAPED"}}"#,
        )
        .unwrap();
        // Path traversal `..` in default_locale must NOT escape `_locales/`.
        let resolved = resolve_chromium_i18n_message(&ext_dir, "__MSG_appName__", Some(".."));
        assert_eq!(resolved, "__MSG_appName__");

        // Nested dict <key>CFBundleDisplayName</key> must not steal outer top-level plist keys,
        // and XML entities unescape properly.
        let xml = r#"<plist><dict>
            <key>Nested</key><dict><key>CFBundleDisplayName</key><string>Wrong</string></dict>
            <key>CFBundleDisplayName</key><string>Right &amp; Safe</string>
        </dict></plist>"#;
        assert_eq!(
            extract_plist_string_value(xml, "CFBundleDisplayName").as_deref(),
            Some("Right & Safe")
        );
    }
}
